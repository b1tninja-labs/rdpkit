//! Second independent reading, part 7 (see `docs/notes/second-reader.md`): the connection-phase
//! layouts and constants, written from the specification text read in the same session, not from
//! the code.
//!
//! * `x224`: TPKT (T.123 clause 8), the Connection Request and Confirm (X.224 13.3, 13.4,
//!   MS-RDPBCGR 2.2.1.1, 2.2.1.1.1, 2.2.1.1.2, 2.2.1.2, 2.2.1.2.1, 2.2.1.2.2) and the Data TPDU
//!   (X.224 13.7).
//! * `mcs`: Connect-Initial and Connect-Response (T.125 clause 7, X.690 8.1.2, 8.3, MS-RDPBCGR
//!   2.2.1.3, 2.2.1.4) and the PER domain PDUs (T.125 clause 7 `DomainMCSPDU`, X.691 11.5.7,
//!   MS-RDPBCGR 2.2.1.5 to 2.2.1.10).
//! * `gcc`: the client and server data blocks (MS-RDPBCGR 2.2.1.3.1 to 2.2.1.3.10.1, 2.2.1.4.2
//!   to 2.2.1.4.6).
//! * `redirect`: the Server Redirection Packet and the Enhanced Security PDU (2.2.13.x),
//!   auto-detect (2.2.14.1.x, 2.2.14.2.x), multitransport bootstrap (2.2.15.x) and heartbeat
//!   (2.2.16.1).
//! * `security` and `info`: the security flag values (2.2.8.1.1.2.1), the Security Exchange PDU
//!   (2.2.1.10.1), the three header forms (2.2.8.1.1.2.2, 2.2.8.1.1.2.3), the key derivation of
//!   5.3.5.1 and 5.3.5.2, the MACs of 5.3.6.1, 5.3.6.1.1 and 5.3.6.2 (re-implemented here from the
//!   text, with HMAC from RFC 2104 section 2) and Triple DES against the SP 800-67 (2004)
//!   Appendix B example.
//!
//! Every vector is hand-assembled octet by octet; the values differ from the dumps of MS-RDPBCGR
//! section 4 so that a bug that survives one set must survive both.

use rdpkit::Error;
use rdpkit::credssp::crypto::md5;
use rdpkit::gcc::{
    CS_CLUSTER, CS_CORE, CS_MCS_MSGCHANNEL, CS_MONITOR, CS_MONITOR_EX, CS_NET, CS_SECURITY,
    CS_UNUSED1, ChannelDef, ClientBlock, ClientClusterData, ClientMonitorData, ClientMonitorExData,
    ClientNetworkData, ClientSecurityData, MonitorAttributes, MonitorDef, SC_CORE,
    SC_MCS_MSGCHANNEL, SC_NET, SC_SECURITY, ServerBlock, ServerCoreData, ServerNetworkData,
    ServerSecurityData, UnknownBlock, decode_client_blocks, decode_server_blocks,
    encode_client_blocks, encode_server_blocks,
};
use rdpkit::info::{self, HeaderForm, Mac, SecurityExchange, SecurityHeader};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, DomainParameters, McsResult};
use rdpkit::redirect::{
    self, AutoDetectRequest, AutoDetectResponse, BwResultsKind, BwStartKind, BwStopKind,
    CertificateMetaElement, EnhancedServerRedirection, HeartbeatPdu, InitiateMultitransportRequest,
    InitiateMultitransportResponse, MultitransportChannelData, MultitransportResult,
    MultitransportSide, NetCharForm, RequestedProtocol, RttRequestKind, Secret, SecurityCookie,
    ServerRedirectionPacket,
};
use rdpkit::security::{
    Des, EncryptionMethod, FIPS_IV, KEY_UPDATE_INTERVAL, TripleDes, derive_fips_keys,
    derive_session_keys, expand_fips_key, fips_signature, mac_signature, sha1,
};
use rdpkit::session::{DisconnectReason, McsPdu};
use rdpkit::x224::{
    ConnectionConfirm, ConnectionRequest, DATA_TPDU_HEADER, NegData, NegReq, TPKT_HEADER_LEN,
    decode_tpkt_header, encode_tpkt_header,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn zeros(n: usize) -> Vec<u8> {
    vec![0; n]
}

/// `n` octets `start, start + step, ...` (wrapping).
fn seq(n: usize, start: u8, step: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            u8::try_from(i % 256)
                .unwrap()
                .wrapping_mul(step)
                .wrapping_add(start)
        })
        .collect()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

// =============================================================================================
// x224
// =============================================================================================

#[test]
fn tpkt_header_t123_clause_8() {
    // T.123 clause 8: octet 1 is 0000 0011, octet 2 reserved, octets 3 and 4 the length of the
    // whole packet, minimum 7 (a 3-octet TPDU), maximum 65535 (a 65531-octet TPDU).
    assert_eq!(TPKT_HEADER_LEN, 4);
    assert_eq!(encode_tpkt_header(3).unwrap(), [0x03, 0x00, 0x00, 0x07]);
    assert_eq!(encode_tpkt_header(300).unwrap(), [0x03, 0x00, 0x01, 0x30]);
    assert_eq!(encode_tpkt_header(65531).unwrap(), [0x03, 0x00, 0xff, 0xff]);
    assert!(matches!(encode_tpkt_header(65532), Err(Error::TooLong(_))));
    assert_eq!(decode_tpkt_header(&[0x03, 0x00, 0x01, 0x30]), Ok(304));
    assert_eq!(decode_tpkt_header(&[0x03, 0x00, 0x00, 0x07]), Ok(7));
    assert_eq!(decode_tpkt_header(&[0x03, 0x00, 0xff, 0xff]), Ok(65535));
    // The reserved octet is not interpreted.
    assert_eq!(decode_tpkt_header(&[0x03, 0x5a, 0x00, 0x20]), Ok(32));
    // Below the 7-octet minimum, a wrong version, and a short buffer.
    assert!(matches!(
        decode_tpkt_header(&[0x03, 0x00, 0x00, 0x06]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode_tpkt_header(&[0x02, 0x00, 0x00, 0x10]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode_tpkt_header(&[0x03, 0x00, 0x00]),
        Err(Error::Truncated)
    ));
}

#[test]
fn data_tpdu_header_x224_13_7() {
    // X.224 13.7.3 class 0: LI = 2 (the two octets after it, 13.2.1), DT code 1111 000y with
    // ROA = 0 (bit 1), then octet 3 = EOT (bit 8) and TPDU-NR (bits 7..1, zero in class 0).
    assert_eq!(DATA_TPDU_HEADER, [0x02, 0b1111_0000, 0b1000_0000]);
}

#[test]
fn connection_request_cookie_and_negotiation_request() {
    // 2.2.1.1: TPKT, x224Crq (LI, CR 1110 0000, DST-REF 0, SRC-REF, class 0), cookie text ending
    // in 0D 0A, rdpNegReq (type 01, flags, length 0008, requestedProtocols).
    let cookie = hex("43 6f 6f 6b 69 65 3a 20 6d 73 74 73 68 61 73 68 3d 61 62 0d 0a");
    assert_eq!(cookie, b"Cookie: mstshash=ab\r\n");
    let wire = cat(&[
        &hex("03 00 00 28"),
        &hex("23 e0 00 00 00 05 00"),
        &cookie,
        &hex("01 00 08 00 03 00 00 00"),
    ]);
    assert_eq!(wire.len(), 0x28);
    let cr = ConnectionRequest::decode(&wire).unwrap();
    assert_eq!(cr.src_ref, 5);
    assert_eq!(cr.routing, cookie);
    assert_eq!(
        cr.neg_req,
        Some(NegReq {
            flags: 0,
            requested_protocols: 0x0000_0003
        })
    );
    assert_eq!(cr.correlation_id, None);
    assert_eq!(cr.encode().unwrap(), wire);
}

#[test]
fn connection_request_routing_token_without_negotiation() {
    // A routing token ends in CR LF as the cookie does (2.2.1.1); no rdpNegReq at all.
    let wire = hex("03 00 00 10  0b e0 00 00 12 34 00  61 62 63 0d 0a");
    let cr = ConnectionRequest::decode(&wire).unwrap();
    assert_eq!(cr.src_ref, 0x1234);
    assert_eq!(cr.routing, b"abc\r\n");
    assert_eq!(cr.neg_req, None);
    assert_eq!(cr.encode().unwrap(), wire);
    // No variable part either: LI 6.
    let bare = hex("03 00 00 0b  06 e0 00 00 00 09 00");
    let cr = ConnectionRequest::decode(&bare).unwrap();
    assert_eq!((cr.src_ref, cr.routing.len(), cr.neg_req), (9, 0, None));
    assert_eq!(cr.encode().unwrap(), bare);
}

#[test]
fn connection_request_correlation_info() {
    // 2.2.1.1.1: CORRELATION_INFO_PRESENT is 0x08 (RESTRICTED_ADMIN_MODE_REQUIRED 0x01 beside
    // it); 2.2.1.1.2: type 06, flags 00, length 0024, correlationId (16), reserved (16, zero).
    let id = hex("11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 10");
    let wire = cat(&[
        &hex("03 00 00 37"),
        &hex("32 e0 00 00 00 01 00"),
        &hex("01 09 08 00 0b 00 00 00"),
        &hex("06 00 24 00"),
        &id,
        &zeros(16),
    ]);
    assert_eq!(wire.len(), 0x37);
    let cr = ConnectionRequest::decode(&wire).unwrap();
    assert_eq!(cr.src_ref, 1);
    assert_eq!(cr.routing, b"");
    assert_eq!(
        cr.neg_req,
        Some(NegReq {
            flags: 0x09,
            requested_protocols: 0x0b
        })
    );
    assert_eq!(cr.correlation_id, Some(arr::<16>(&id)));
    assert_eq!(cr.encode().unwrap(), wire);

    // The flag and the structure go together ("MUST be present", "MUST NOT be present").
    let mut no_flag = wire.clone();
    no_flag[12] = 0x01; // flags without CORRELATION_INFO_PRESENT, structure still there
    assert!(ConnectionRequest::decode(&no_flag).is_err());
    let flag_only = cat(&[
        &hex("03 00 00 13  0e e0 00 00 00 01 00"),
        &hex("01 08 08 00 00 00 00 00"),
    ]);
    assert!(ConnectionRequest::decode(&flag_only).is_err());
    // reserved MUST be zero.
    let mut reserved = wire.clone();
    reserved[wire.len() - 1] = 1;
    assert!(ConnectionRequest::decode(&reserved).is_err());
    // flags octet of the correlation structure and its length are fixed.
    let mut bad_len = wire.clone();
    bad_len[4 + 7 + 8 + 2] = 0x23;
    assert!(ConnectionRequest::decode(&bad_len).is_err());
}

#[test]
fn connection_confirm_negotiation_response() {
    // 2.2.1.2.1: type 02, flags (0x01 EXTENDED_CLIENT_DATA_SUPPORTED, 0x02
    // DYNVC_GFX_PROTOCOL_SUPPORTED, 0x10 REDIRECTED_AUTHENTICATION_MODE_SUPPORTED), length 0008,
    // selectedProtocol. CC code is 1101 0000 (X.224 13.4.3 a).
    let wire = hex("03 00 00 13  0e d0 12 34 56 78 00  02 13 08 00 02 00 00 00");
    let cc = ConnectionConfirm::decode(&wire).unwrap();
    assert_eq!((cc.dst_ref, cc.src_ref), (0x1234, 0x5678));
    assert_eq!(
        cc.neg_data().unwrap(),
        Some(NegData::Response {
            flags: 0x13,
            selected_protocol: 2
        })
    );
    assert_eq!(cc.encode().unwrap(), wire);
    assert_eq!(
        ConnectionConfirm::with_neg_data(
            0x1234,
            0x5678,
            NegData::Response {
                flags: 0x13,
                selected_protocol: 2
            }
        )
        .encode()
        .unwrap(),
        wire
    );
    // No rdpNegData: LI 6, seven TPDU octets.
    let bare = hex("03 00 00 0b  06 d0 00 00 12 34 00");
    let cc = ConnectionConfirm::decode(&bare).unwrap();
    assert_eq!(
        (cc.dst_ref, cc.src_ref, cc.neg_data().unwrap()),
        (0, 0x1234, None)
    );
    assert_eq!(cc.encode().unwrap(), bare);
}

#[test]
fn negotiation_selected_protocol_and_failure_code_tables() {
    // 2.2.1.2.1 selectedProtocol values.
    for (value, le) in [
        (0x00u32, "00 00 00 00"),
        (0x01, "01 00 00 00"),
        (0x02, "02 00 00 00"),
        (0x04, "04 00 00 00"),
        (0x08, "08 00 00 00"),
        (0x10, "10 00 00 00"),
    ] {
        let want = cat(&[&hex("02 00 08 00"), &hex(le)]);
        let neg = NegData::Response {
            flags: 0,
            selected_protocol: value,
        };
        assert_eq!(neg.to_bytes().to_vec(), want, "protocol {value:#x}");
        assert_eq!(NegData::from_bytes(&want).unwrap(), neg);
    }
    // 2.2.1.2.2: type 03, flags 00, length 0008, failureCode 1 to 7.
    for code in 1u32..=7 {
        let want = cat(&[&hex("03 00 08 00"), &code.to_le_bytes()]);
        let neg = NegData::Failure { failure_code: code };
        assert_eq!(neg.to_bytes().to_vec(), want, "failure {code}");
        assert_eq!(NegData::from_bytes(&want).unwrap(), neg);
    }
    // A failure's flags MUST be zero.
    assert!(NegData::from_bytes(&hex("03 01 08 00 05 00 00 00")).is_err());
    // A length other than 0008 and a type 01 (a request) are not a response.
    assert!(NegData::from_bytes(&hex("02 00 09 00 00 00 00 00")).is_err());
    assert!(NegData::from_bytes(&hex("01 00 08 00 03 00 00 00")).is_err());
    // A failure Connection Confirm, whole.
    let wire = hex("03 00 00 13  0e d0 00 00 00 01 00  03 00 08 00 05 00 00 00");
    let cc = ConnectionConfirm::decode(&wire).unwrap();
    assert_eq!(
        cc.neg_data().unwrap(),
        Some(NegData::Failure { failure_code: 5 })
    );
    assert_eq!(cc.encode().unwrap(), wire);
}

#[test]
fn x224_pdus_must_be_exactly_one_tpkt() {
    let ok = hex("03 00 00 0b  06 d0 00 00 12 34 00");
    assert!(ConnectionConfirm::decode(&ok).is_ok());
    let mut longer = ok.clone();
    longer.push(0);
    assert!(ConnectionConfirm::decode(&longer).is_err());
    assert!(ConnectionConfirm::decode(&ok[..10]).is_err());
    // A CR is not a CC (1110 against 1101 in bits 8 to 5 of octet 2).
    assert!(ConnectionConfirm::decode(&hex("03 00 00 0b  06 e0 00 00 12 34 00")).is_err());
    assert!(ConnectionRequest::decode(&ok).is_err());
}

// =============================================================================================
// mcs: Connect-Initial and Connect-Response (BER)
// =============================================================================================

#[test]
fn mcs_connect_initial_hand_assembled_ber() {
    // T.125 clause 7: Connect-Initial ::= [APPLICATION 101] IMPLICIT SEQUENCE { callingDomainSelector
    // OCTET STRING, calledDomainSelector OCTET STRING, upwardFlag BOOLEAN, targetParameters,
    // minimumParameters, maximumParameters DomainParameters, userData OCTET STRING }.
    // [APPLICATION 101], constructed: bits 8 7 = 01, bit 6 = 1, 11111, then 101 = 0x65
    // (X.690 8.1.2.4): 7f 65. Universal tags: INTEGER 2, OCTET STRING 4, BOOLEAN 1, SEQUENCE 16
    // (constructed: 0x30) (X.680 Table 1).
    let target = hex(
        "30 19  02 01 07  02 01 03  02 01 00  02 01 01  02 01 00  02 01 01  02 02 10 00  02 01 02",
    );
    let minimum = hex(
        "30 19  02 01 01  02 01 01  02 01 01  02 01 01  02 01 00  02 01 01  02 02 04 20  02 01 02",
    );
    // 65535 is 00 ff ff (X.690 8.3.2: the shortest two's-complement form), 128 is 00 80.
    let maximum = hex(
        "30 1f  02 03 00 ff ff  02 03 00 ff ff  02 03 00 ff ff  02 01 01  02 01 00  02 01 01  02 02 00 80  02 01 02",
    );
    let body = cat(&[
        &hex("04 01 01  04 01 01  01 01 ff"),
        &target,
        &minimum,
        &maximum,
        &hex("04 03 aa bb cc"),
    ]);
    assert_eq!(body.len(), 0x65);
    let wire = cat(&[&hex("03 00 00 6f  02 f0 80"), &hex("7f 65 65"), &body]);
    assert_eq!(wire.len(), 0x6f);

    let ci = ConnectInitial::decode(&wire).unwrap();
    assert_eq!(ci.calling_domain_selector, [1]);
    assert_eq!(ci.called_domain_selector, [1]);
    assert!(ci.upward_flag);
    assert_eq!(
        ci.target_parameters,
        DomainParameters {
            max_channel_ids: 7,
            max_user_ids: 3,
            max_token_ids: 0,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 4096,
            protocol_version: 2,
        }
    );
    assert_eq!(
        ci.minimum_parameters,
        DomainParameters {
            max_channel_ids: 1,
            max_user_ids: 1,
            max_token_ids: 1,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 1056,
            protocol_version: 2,
        }
    );
    assert_eq!(
        ci.maximum_parameters,
        DomainParameters {
            max_channel_ids: 65535,
            max_user_ids: 65535,
            max_token_ids: 65535,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 128,
            protocol_version: 2,
        }
    );
    assert_eq!(ci.user_data, [0xaa, 0xbb, 0xcc]);
    assert_eq!(ci.encode().unwrap(), wire);
}

#[test]
fn mcs_connect_response_hand_assembled_ber() {
    // Connect-Response ::= [APPLICATION 102] IMPLICIT SEQUENCE { result Result (ENUMERATED,
    // universal 10: 0a), calledConnectId INTEGER, domainParameters, userData OCTET STRING }.
    let params = hex(
        "30 1a  02 01 22  02 01 03  02 01 00  02 01 01  02 01 00  02 01 01  02 03 00 ff f8  02 01 02",
    );
    for (result, enumerated) in [
        (McsResult::Successful, 0u8),
        (McsResult::DomainMerging, 1),
        (McsResult::DomainNotHierarchical, 2),
        (McsResult::NoSuchChannel, 3),
        (McsResult::NoSuchDomain, 4),
        (McsResult::NoSuchUser, 5),
        (McsResult::NotAdmitted, 6),
        (McsResult::OtherUserId, 7),
        (McsResult::ParametersUnacceptable, 8),
        (McsResult::TokenNotAvailable, 9),
        (McsResult::TokenNotPossessed, 10),
        (McsResult::TooManyChannels, 11),
        (McsResult::TooManyTokens, 12),
        (McsResult::TooManyUsers, 13),
        (McsResult::UnspecifiedFailure, 14),
        (McsResult::UserRejected, 15),
    ] {
        let body = cat(&[
            &[0x0a, 0x01, enumerated],
            &hex("02 01 22"),
            &params,
            &hex("04 02 de ad"),
        ]);
        assert_eq!(body.len(), 0x26);
        let wire = cat(&[&hex("03 00 00 30  02 f0 80  7f 66 26"), &body]);
        assert_eq!(wire.len(), 0x30);
        let cr = ConnectResponse::decode(&wire).unwrap();
        assert_eq!(cr.result, result, "result {enumerated}");
        assert_eq!(cr.called_connect_id, 0x22);
        assert_eq!(cr.domain_parameters.max_mcs_pdu_size, 65528);
        assert_eq!(cr.domain_parameters.max_channel_ids, 34);
        assert_eq!(cr.user_data, [0xde, 0xad]);
        assert_eq!(cr.encode().unwrap(), wire);
    }
    // Result is ENUMERATED with 16 values; 16 is out of range.
    let body = cat(&[&hex("0a 01 10  02 01 22"), &params, &hex("04 02 de ad")]);
    let wire = cat(&[&hex("03 00 00 30  02 f0 80  7f 66 26"), &body]);
    assert!(ConnectResponse::decode(&wire).is_err());
}

// =============================================================================================
// mcs: the PER domain PDUs (ALIGNED PER of T.125 clause 7 DomainMCSPDU)
// =============================================================================================

#[test]
fn domain_mcspdu_choice_indices_count_the_alternatives() {
    // T.125 clause 7 DomainMCSPDU lists 43 alternatives (plumbDomainIndication first, tokenTestConfirm
    // last), so the index is a 6-bit field (X.691 11.5.7.1: range 43 is at most 255). The index of
    // each alternative is its position in that list, which the [APPLICATION n] numbers also give:
    // erectDomainRequest 1, attachUserRequest 10, attachUserConfirm 11, channelJoinRequest 14,
    // channelJoinConfirm 15, sendDataRequest 25, sendDataIndication 26.
    let first_octets = [
        (
            McsPdu::ErectDomainRequest {
                sub_height: 0,
                sub_interval: 0,
            },
            1u8,
        ),
        (McsPdu::AttachUserRequest, 10),
        (
            McsPdu::AttachUserConfirm {
                result: McsResult::Successful,
                initiator: None,
            },
            11,
        ),
        (
            McsPdu::ChannelJoinRequest {
                initiator: 1001,
                channel_id: 0,
            },
            14,
        ),
        (
            McsPdu::ChannelJoinConfirm {
                result: McsResult::Successful,
                initiator: 1001,
                requested: 0,
                channel_id: None,
            },
            15,
        ),
        (
            McsPdu::SendData {
                indication: false,
                initiator: 1001,
                channel_id: 0,
                data_priority: 0,
                segmentation: 0,
                user_data: vec![],
            },
            25,
        ),
        (
            McsPdu::SendData {
                indication: true,
                initiator: 1001,
                channel_id: 0,
                data_priority: 0,
                segmentation: 0,
                user_data: vec![],
            },
            26,
        ),
    ];
    for (pdu, index) in first_octets {
        let wire = pdu.encode().unwrap();
        assert_eq!(wire[0] >> 2, index, "{pdu:?}");
    }
}

#[test]
fn domain_pdu_erect_attach_join_hand_assembled() {
    // ErectDomainRequest: index 1 (000001 00), then subHeight and subInterval, each
    // INTEGER (0..MAX): an aligned length octet and the minimal octets (X.691 11.7).
    let cases: &[(u32, u32, &str)] = &[
        (0, 0, "04 01 00 01 00"),
        (256, 128, "04 02 01 00 01 80"),
        (65536, 7, "04 03 01 00 00 01 07"),
    ];
    for (h, i, wire) in cases {
        let pdu = McsPdu::ErectDomainRequest {
            sub_height: *h,
            sub_interval: *i,
        };
        assert_eq!(pdu.encode().unwrap(), hex(wire));
        assert_eq!(McsPdu::decode(&hex(wire)).unwrap(), pdu);
    }
    // 2.2.1.6: the Attach User Request is one octet, index 10 = 001010 00.
    assert_eq!(McsPdu::AttachUserRequest.encode().unwrap(), [0x28]);
    assert_eq!(McsPdu::decode(&[0x28]).unwrap(), McsPdu::AttachUserRequest);
    // 2.2.1.8: Channel Join Request, 5 octets: index 14 (0x38), initiator as UserId
    // (INTEGER 1001..65535, two octets of value - 1001), channelId (two octets).
    let join = McsPdu::ChannelJoinRequest {
        initiator: 1010,
        channel_id: 1004,
    };
    assert_eq!(join.encode().unwrap(), hex("38 00 09 03 ec"));
    assert_eq!(McsPdu::decode(&hex("38 00 09 03 ec")).unwrap(), join);
    let join = McsPdu::ChannelJoinRequest {
        initiator: 65535,
        channel_id: 65535,
    };
    assert_eq!(join.encode().unwrap(), hex("38 fc 16 ff ff"));
    assert_eq!(McsPdu::decode(&hex("38 fc 16 ff ff")).unwrap(), join);
    // A UserId below 1001 is outside the type.
    assert!(
        McsPdu::ChannelJoinRequest {
            initiator: 1000,
            channel_id: 1
        }
        .encode()
        .is_err()
    );
}

#[test]
fn domain_pdu_confirms_pack_result_into_four_bits() {
    // AttachUserConfirm: index 11 (001011), bit 'initiator present', then Result as 4 bits
    // (ENUMERATED of 16 values), padded to the octet before the aligned UserId.
    let ok = McsPdu::AttachUserConfirm {
        result: McsResult::Successful,
        initiator: Some(1010),
    };
    assert_eq!(ok.encode().unwrap(), hex("2e 00 00 09"));
    assert_eq!(McsPdu::decode(&hex("2e 00 00 09")).unwrap(), ok);
    // rt-other-user-id (7) = 0111: its top bit ends the first octet, 111 starts the second.
    let seven = McsPdu::AttachUserConfirm {
        result: McsResult::OtherUserId,
        initiator: Some(1010),
    };
    assert_eq!(seven.encode().unwrap(), hex("2e e0 00 09"));
    assert_eq!(McsPdu::decode(&hex("2e e0 00 09")).unwrap(), seven);
    // rt-unspecified-failure (14) = 1110, no initiator.
    let fail = McsPdu::AttachUserConfirm {
        result: McsResult::UnspecifiedFailure,
        initiator: None,
    };
    assert_eq!(fail.encode().unwrap(), hex("2d c0"));
    assert_eq!(McsPdu::decode(&hex("2d c0")).unwrap(), fail);

    // ChannelJoinConfirm: index 15 (001111), bit 'channelId present', Result, initiator,
    // requested, channelId.
    let join_ok = McsPdu::ChannelJoinConfirm {
        result: McsResult::Successful,
        initiator: 1010,
        requested: 1004,
        channel_id: Some(1004),
    };
    assert_eq!(join_ok.encode().unwrap(), hex("3e 00 00 09 03 ec 03 ec"));
    assert_eq!(
        McsPdu::decode(&hex("3e 00 00 09 03 ec 03 ec")).unwrap(),
        join_ok
    );
    // rt-no-such-channel (3) = 0011 and no channelId: 3c, then 011 in the top bits.
    let join_no = McsPdu::ChannelJoinConfirm {
        result: McsResult::NoSuchChannel,
        initiator: 1010,
        requested: 1004,
        channel_id: None,
    };
    assert_eq!(join_no.encode().unwrap(), hex("3c 60 00 09 03 ec"));
    assert_eq!(McsPdu::decode(&hex("3c 60 00 09 03 ec")).unwrap(), join_no);
    // Every result value 0..=15 round-trips through the 4-bit field.
    let all = [
        McsResult::Successful,
        McsResult::DomainMerging,
        McsResult::DomainNotHierarchical,
        McsResult::NoSuchChannel,
        McsResult::NoSuchDomain,
        McsResult::NoSuchUser,
        McsResult::NotAdmitted,
        McsResult::OtherUserId,
        McsResult::ParametersUnacceptable,
        McsResult::TokenNotAvailable,
        McsResult::TokenNotPossessed,
        McsResult::TooManyChannels,
        McsResult::TooManyTokens,
        McsResult::TooManyUsers,
        McsResult::UnspecifiedFailure,
        McsResult::UserRejected,
    ];
    for (n, result) in all.into_iter().enumerate() {
        let n = u8::try_from(n).unwrap();
        let wire = [0x2c | (n >> 3), (n & 7) << 5];
        assert_eq!(
            McsPdu::decode(&wire).unwrap(),
            McsPdu::AttachUserConfirm {
                result,
                initiator: None
            },
            "result {n}"
        );
    }
}

#[test]
fn domain_pdu_send_data_priority_segmentation_and_length() {
    // SendDataRequest: index 25 (0x64), initiator (UserId), channelId, DataPriority (2 bits:
    // top 0, high 1, medium 2, low 3), Segmentation (BIT STRING SIZE(2), begin first: 10 is
    // begin only, 01 end only, 11 both), padding, then the userData length determinant.
    let medium_begin = McsPdu::SendData {
        indication: false,
        initiator: 1010,
        channel_id: 1004,
        data_priority: 2,
        segmentation: 2,
        user_data: b"hello".to_vec(),
    };
    let wire = hex("64 00 09 03 ec a0 05 68 65 6c 6c 6f");
    assert_eq!(medium_begin.encode().unwrap(), wire);
    assert_eq!(McsPdu::decode(&wire).unwrap(), medium_begin);
    // SendDataIndication: index 26 (0x68), low priority (11), end only (01): 1101 0000.
    let low_end = McsPdu::SendData {
        indication: true,
        initiator: 1002,
        channel_id: 1003,
        data_priority: 3,
        segmentation: 1,
        user_data: vec![0x55],
    };
    let wire = hex("68 00 01 03 eb d0 01 55");
    assert_eq!(low_end.encode().unwrap(), wire);
    assert_eq!(McsPdu::decode(&wire).unwrap(), low_end);
    // top priority, both: 0011 0000.
    assert_eq!(
        McsPdu::SendData {
            indication: false,
            initiator: 1001,
            channel_id: 1,
            data_priority: 0,
            segmentation: 3,
            user_data: vec![],
        }
        .encode()
        .unwrap(),
        hex("64 00 00 00 01 30 00")
    );
    // Unconstrained OCTET STRING length (X.691 11.9): one octet up to 127, then 10xxxxxx xxxxxxxx.
    for (n, prefix) in [
        (127usize, "7f"),
        (128, "80 80"),
        (130, "80 82"),
        (300, "81 2c"),
    ] {
        let data = seq(n, 1, 3);
        let pdu = McsPdu::SendData {
            indication: false,
            initiator: 1010,
            channel_id: 1003,
            data_priority: 1,
            segmentation: 3,
            user_data: data.clone(),
        };
        let want = cat(&[&hex("64 00 09 03 eb 70"), &hex(prefix), &data]);
        assert_eq!(pdu.encode().unwrap(), want, "length {n}");
        assert_eq!(McsPdu::decode(&want).unwrap(), pdu);
    }
    // to_packet adds TPKT and the Data TPDU (13.7): 4 + 3 + the PDU.
    let pdu = McsPdu::AttachUserRequest;
    assert_eq!(pdu.to_packet().unwrap(), hex("03 00 00 08 02 f0 80 28"));
}

#[test]
fn domain_pdu_disconnect_provider_ultimatum_reason_is_three_bits() {
    // choice 8 (000010), then Reason as 3 bits (5 values), padded: rn-user-requested (3) is
    // 000010 01 | 1 0000000.
    let wire = hex("21 80");
    assert_eq!(
        McsPdu::decode(&wire).unwrap(),
        McsPdu::DisconnectProviderUltimatum {
            reason: DisconnectReason::UserRequested
        }
    );
    for (n, reason) in [
        DisconnectReason::DomainDisconnected,
        DisconnectReason::ProviderInitiated,
        DisconnectReason::TokenPurged,
        DisconnectReason::UserRequested,
        DisconnectReason::ChannelPurged,
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(n).unwrap();
        let want = [0x20 | (n >> 1), (n & 1) << 7];
        let pdu = McsPdu::DisconnectProviderUltimatum { reason };
        assert_eq!(pdu.encode().unwrap(), want);
        assert_eq!(McsPdu::decode(&want).unwrap(), pdu);
    }
    // 5 is not a Reason.
    assert!(McsPdu::decode(&hex("22 80")).is_err());
}

#[test]
fn domain_pdu_other_choices_are_unsupported_not_misread() {
    // plumbDomainIndication (0) and tokenGrabRequest (29) are valid DomainMCSPDU alternatives this
    // crate does not model.
    assert!(matches!(
        McsPdu::decode(&[0x00, 0x00]),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        McsPdu::decode(&[29 << 2, 0x00, 0x00]),
        Err(Error::Unsupported(_))
    ));
}

// =============================================================================================
// gcc
// =============================================================================================

#[test]
fn gcc_block_type_constants_2_2_1_3_1_and_2_2_1_4_1() {
    assert_eq!(CS_CORE, 0xC001);
    assert_eq!(CS_SECURITY, 0xC002);
    assert_eq!(CS_NET, 0xC003);
    assert_eq!(CS_CLUSTER, 0xC004);
    assert_eq!(CS_MONITOR, 0xC005);
    assert_eq!(CS_MCS_MSGCHANNEL, 0xC006);
    assert_eq!(CS_MONITOR_EX, 0xC008);
    assert_eq!(redirect::CS_MULTITRANSPORT, 0xC00A);
    assert_eq!(CS_UNUSED1, 0xC00C);
    assert_eq!(SC_CORE, 0x0C01);
    assert_eq!(SC_SECURITY, 0x0C02);
    assert_eq!(SC_NET, 0x0C03);
    assert_eq!(SC_MCS_MSGCHANNEL, 0x0C04);
    assert_eq!(redirect::SC_MULTITRANSPORT, 0x0C08);
}

#[test]
fn client_core_data_full_field_order() {
    // 2.2.1.3.2 order: header, version, desktopWidth, desktopHeight, colorDepth, SASSequence,
    // keyboardLayout, clientBuild, clientName (32), keyboardType, keyboardSubType,
    // keyboardFunctionKey, imeFileName (64), then the optional chain postBeta2ColorDepth,
    // clientProductId, serialNumber, highColorDepth, supportedColorDepths, earlyCapabilityFlags,
    // clientDigProductId (64), connectionType, pad1octet, serverSelectedProtocol,
    // desktopPhysicalWidth, desktopPhysicalHeight, desktopOrientation, desktopScaleFactor,
    // deviceScaleFactor.
    let mut name = hex("41 00 42 00");
    name.extend(zeros(28));
    let mut dig = hex("5a 00");
    dig.extend(zeros(62));
    let fixed = cat(&[
        &hex("04 00 08 00"), // version 0x00080004
        &hex("00 05"),       // desktopWidth 1280
        &hex("20 03"),       // desktopHeight 800
        &hex("01 ca"),       // colorDepth RNS_UD_COLOR_8BPP 0xCA01
        &hex("03 aa"),       // SASSequence RNS_UD_SAS_DEL 0xAA03
        &hex("09 04 00 00"), // keyboardLayout 0x409
        &hex("b1 1d 00 00"), // clientBuild 7601
        &name,
        &hex("04 00 00 00"), // keyboardType
        &hex("00 00 00 00"), // keyboardSubType
        &hex("0c 00 00 00"), // keyboardFunctionKey
        &zeros(64),          // imeFileName
    ]);
    assert_eq!(fixed.len(), 128);
    let optional = cat(&[
        &hex("03 ca"),       // postBeta2ColorDepth RNS_UD_COLOR_16BPP_565
        &hex("01 00"),       // clientProductId
        &hex("00 00 00 00"), // serialNumber
        &hex("18 00"),       // highColorDepth HIGH_COLOR_24BPP
        &hex("07 00"),       // supportedColorDepths 24 | 16 | 15
        &hex("41 01"),       // earlyCapabilityFlags 0x0141
        &dig,                // clientDigProductId
        &hex("06"),          // connectionType LAN
        &hex("00"),          // pad1octet
        &hex("02 00 00 00"), // serverSelectedProtocol
        &hex("58 02 00 00"), // desktopPhysicalWidth 600
        &hex("54 01 00 00"), // desktopPhysicalHeight 340
        &hex("5a 00"),       // desktopOrientation 90
        &hex("96 00 00 00"), // desktopScaleFactor 150
        &hex("8c 00 00 00"), // deviceScaleFactor 140
    ]);
    assert_eq!(optional.len(), 102);
    let wire = cat(&[&hex("01 c0 ea 00"), &fixed, &optional]);
    assert_eq!(wire.len(), 0xea);

    let blocks = decode_client_blocks(&wire).unwrap();
    assert_eq!(blocks.len(), 1);
    let ClientBlock::Core(core) = &blocks[0] else {
        panic!("not a core block")
    };
    assert_eq!(core.version, 0x0008_0004);
    assert_eq!((core.desktop_width, core.desktop_height), (1280, 800));
    assert_eq!(core.color_depth, 0xca01);
    assert_eq!(core.sas_sequence, 0xaa03);
    assert_eq!(core.keyboard_layout, 0x409);
    assert_eq!(core.client_build, 7601);
    assert_eq!(core.client_name.to_vec(), name);
    assert_eq!(core.keyboard_type, 4);
    assert_eq!(core.keyboard_sub_type, 0);
    assert_eq!(core.keyboard_function_key, 12);
    assert_eq!(core.ime_file_name, [0; 64]);
    let o = &core.optional;
    assert_eq!(o.post_beta2_color_depth, Some(0xca03));
    assert_eq!(o.client_product_id, Some(1));
    assert_eq!(o.serial_number, Some(0));
    assert_eq!(o.high_color_depth, Some(0x18));
    assert_eq!(o.supported_color_depths, Some(7));
    assert_eq!(o.early_capability_flags, Some(0x0141));
    assert_eq!(o.client_dig_product_id.map(|d| d.to_vec()), Some(dig));
    assert_eq!(o.connection_type, Some(6));
    assert_eq!(o.pad1octet, Some(0));
    assert_eq!(o.server_selected_protocol, Some(2));
    assert_eq!(o.desktop_physical_width, Some(600));
    assert_eq!(o.desktop_physical_height, Some(340));
    assert_eq!(o.desktop_orientation, Some(90));
    assert_eq!(o.desktop_scale_factor, Some(150));
    assert_eq!(o.device_scale_factor, Some(140));
    assert_eq!(encode_client_blocks(&blocks).unwrap(), wire);
}

#[test]
fn client_core_data_optional_chain_may_stop_at_each_field_boundary() {
    // Every optional field requires its predecessor ("If this field is not present, all of the
    // subsequent fields MUST NOT be present"), so the block may end after any field. Offsets
    // after the 128-octet fixed part: 2, 4, 8, 10, 12, 14, 78, 79, 80, 84, 88, 92, 94, 98, 102.
    let mut name = hex("41 00");
    name.extend(zeros(30));
    let fixed = cat(&[
        &hex("04 00 08 00 00 05 20 03 01 ca 03 aa 09 04 00 00 b1 1d 00 00"),
        &name,
        &hex("04 00 00 00 00 00 00 00 0c 00 00 00"),
        &zeros(64),
    ]);
    let tail = seq(102, 0x80, 1);
    for end in [
        0usize, 2, 4, 8, 10, 12, 14, 78, 79, 80, 84, 88, 92, 94, 98, 102,
    ] {
        let len = u16::try_from(4 + 128 + end).unwrap();
        let wire = cat(&[&[0x01, 0xc0], &len.to_le_bytes(), &fixed, &tail[..end]]);
        let blocks = decode_client_blocks(&wire).unwrap_or_else(|e| panic!("tail {end}: {e}"));
        assert_eq!(encode_client_blocks(&blocks).unwrap(), wire, "tail {end}");
        let ClientBlock::Core(core) = &blocks[0] else {
            panic!()
        };
        let o = &core.optional;
        // The count of present fields follows the table of offsets.
        let present = [
            o.post_beta2_color_depth.is_some(),
            o.client_product_id.is_some(),
            o.serial_number.is_some(),
            o.high_color_depth.is_some(),
            o.supported_color_depths.is_some(),
            o.early_capability_flags.is_some(),
            o.client_dig_product_id.is_some(),
            o.connection_type.is_some(),
            o.pad1octet.is_some(),
            o.server_selected_protocol.is_some(),
            o.desktop_physical_width.is_some(),
            o.desktop_physical_height.is_some(),
            o.desktop_orientation.is_some(),
            o.desktop_scale_factor.is_some(),
            o.device_scale_factor.is_some(),
        ]
        .into_iter()
        .filter(|p| *p)
        .count();
        let want = [
            0usize, 2, 4, 8, 10, 12, 14, 78, 79, 80, 84, 88, 92, 94, 98, 102,
        ]
        .iter()
        .position(|e| *e == end)
        .unwrap();
        assert_eq!(present, want, "tail {end}");
    }
    // A field cut in the middle is not a field.
    let wire = cat(&[&hex("01 c0 87 00"), &fixed, &tail[..3]]);
    assert!(decode_client_blocks(&wire).is_err());
}

#[test]
fn client_security_net_cluster_message_channel_and_unused_blocks() {
    // 2.2.1.3.3: encryptionMethods (40BIT 0x01, 128BIT 0x02, 56BIT 0x08, FIPS 0x10) then
    // extEncryptionMethods (French locale only: methods 0, ext carries the set).
    let wire = hex("02 c0 0c 00  1b 00 00 00  00 00 00 00");
    assert_eq!(
        decode_client_blocks(&wire).unwrap(),
        [ClientBlock::Security(ClientSecurityData {
            encryption_methods: 0x01 | 0x02 | 0x08 | 0x10,
            ext_encryption_methods: 0,
        })]
    );
    let french = hex("02 c0 0c 00  00 00 00 00  0a 00 00 00");
    let blocks = decode_client_blocks(&french).unwrap();
    assert_eq!(
        blocks,
        [ClientBlock::Security(ClientSecurityData {
            encryption_methods: 0,
            ext_encryption_methods: 0x0a,
        })]
    );
    assert_eq!(encode_client_blocks(&blocks).unwrap(), french);

    // 2.2.1.3.4: channelCount (max 31), then CHANNEL_DEF: name (8, NUL padded), options.
    // CHANNEL_OPTION_INITIALIZED 0x80000000, COMPRESS_RDP 0x00800000, ENCRYPT_RDP 0x40000000,
    // SHOW_PROTOCOL 0x00200000.
    let net = cat(&[
        &hex("03 c0 20 00  02 00 00 00"),
        b"rdpdr\0\0\0",
        &hex("00 00 80 80"),
        b"cliprdr\0",
        &hex("00 00 20 c0"),
    ]);
    let blocks = decode_client_blocks(&net).unwrap();
    assert_eq!(
        blocks,
        [ClientBlock::Network(ClientNetworkData {
            channels: vec![
                ChannelDef {
                    name: *b"rdpdr\0\0\0",
                    options: 0x8000_0000 | 0x0080_0000,
                },
                ChannelDef {
                    name: *b"cliprdr\0",
                    options: 0x8000_0000 | 0x4000_0000 | 0x0020_0000,
                },
            ]
        })]
    );
    assert_eq!(encode_client_blocks(&blocks).unwrap(), net);
    // channelCount above 31 is refused.
    let mut too_many = hex("03 c0 18 01  20 00 00 00");
    too_many.extend(zeros(32 * 12));
    assert!(decode_client_blocks(&too_many).is_err());

    // 2.2.1.3.5: Flags then RedirectedSessionID. REDIRECTION_SUPPORTED 0x01,
    // REDIRECTED_SESSIONID_FIELD_VALID 0x02, version mask 0x3C (REDIRECTION_VERSION4 = 3, so
    // 3 << 2 = 0x0c), REDIRECTED_SMARTCARD 0x40.
    let cluster = hex("04 c0 0c 00  4f 00 00 00  07 00 00 00");
    let blocks = decode_client_blocks(&cluster).unwrap();
    assert_eq!(
        blocks,
        [ClientBlock::Cluster(ClientClusterData {
            flags: 0x01 | 0x02 | (3 << 2) | 0x40,
            redirected_session_id: 7,
        })]
    );
    let ClientBlock::Cluster(c) = &blocks[0] else {
        panic!()
    };
    assert_eq!(c.redirection_version(), Some(3));
    assert_eq!(c.requested_session_id(), Some(7));
    assert_eq!(encode_client_blocks(&blocks).unwrap(), cluster);

    // 2.2.1.3.7: CS_MCS_MSGCHANNEL carries a flags word that MUST be zero.
    let msg = hex("06 c0 08 00  00 00 00 00");
    let blocks = decode_client_blocks(&msg).unwrap();
    assert_eq!(blocks, [ClientBlock::MessageChannel]);
    assert_eq!(encode_client_blocks(&blocks).unwrap(), msg);
    assert!(decode_client_blocks(&hex("06 c0 08 00  01 00 00 00")).is_err());

    // 2.2.1.3.9: CS_UNUSED1 carries two padding octets that are ignored; kept.
    let unused = hex("0c c0 06 00  12 34");
    let blocks = decode_client_blocks(&unused).unwrap();
    assert_eq!(blocks, [ClientBlock::Unused1(0x3412)]);
    assert_eq!(encode_client_blocks(&blocks).unwrap(), unused);

    // An unknown type is kept whole.
    let unknown = hex("7f c1 08 00  de ad be ef");
    let blocks = decode_client_blocks(&unknown).unwrap();
    assert_eq!(
        blocks,
        [ClientBlock::Unknown(UnknownBlock {
            block_type: 0xc17f,
            data: hex("de ad be ef"),
        })]
    );
    assert_eq!(encode_client_blocks(&blocks).unwrap(), unknown);
}

#[test]
fn client_monitor_and_monitor_ex_blocks() {
    // 2.2.1.3.6: flags (zero), monitorCount (max 16), TS_MONITOR_DEF x n: left, top, right
    // (inclusive), bottom (inclusive), flags (TS_MONITOR_PRIMARY 0x01).
    // 2.2.1.3.10: flags (zero), monitorAttributeSize (20), monitorCount, TS_MONITOR_ATTRIBUTES:
    // physicalWidth, physicalHeight, orientation, desktopScaleFactor, deviceScaleFactor.
    let monitor = hex("05 c0 34 00  00 00 00 00  02 00 00 00  \
         00 00 00 00  00 00 00 00  7f 07 00 00  37 04 00 00  01 00 00 00  \
         80 07 00 00  00 00 00 00  ff 0e 00 00  37 04 00 00  00 00 00 00");
    let monitor_ex = hex("08 c0 38 00  00 00 00 00  14 00 00 00  02 00 00 00  \
         58 02 00 00  54 01 00 00  00 00 00 00  64 00 00 00  64 00 00 00  \
         d0 02 00 00  7e 01 00 00  5a 00 00 00  8c 00 00 00  8c 00 00 00");
    let wire = cat(&[&monitor, &monitor_ex]);
    let blocks = decode_client_blocks(&wire).unwrap();
    assert_eq!(
        blocks,
        [
            ClientBlock::Monitor(ClientMonitorData {
                monitors: vec![
                    MonitorDef {
                        left: 0,
                        top: 0,
                        right: 1919,
                        bottom: 1079,
                        flags: 1
                    },
                    MonitorDef {
                        left: 1920,
                        top: 0,
                        right: 3839,
                        bottom: 1079,
                        flags: 0
                    },
                ]
            }),
            ClientBlock::MonitorEx(ClientMonitorExData {
                attributes: vec![
                    MonitorAttributes {
                        physical_width: 600,
                        physical_height: 340,
                        orientation: 0,
                        desktop_scale_factor: 100,
                        device_scale_factor: 100,
                    },
                    MonitorAttributes {
                        physical_width: 720,
                        physical_height: 382,
                        orientation: 90,
                        desktop_scale_factor: 140,
                        device_scale_factor: 140,
                    },
                ]
            }),
        ]
    );
    assert_eq!(encode_client_blocks(&blocks).unwrap(), wire);
    // monitorAttributeSize MUST be 20.
    let mut bad = wire.clone();
    bad[monitor.len() + 8] = 0x18;
    assert!(decode_client_blocks(&bad).is_err());
    // A negative coordinate is a signed 32-bit value (left of the primary monitor).
    let neg = hex("05 c0 20 00  00 00 00 00  01 00 00 00  \
         00 f8 ff ff  00 00 00 00  ff ff ff ff  37 04 00 00  00 00 00 00");
    let monitor = decode_client_blocks(&neg);
    // The only monitor is not the primary, so it need not be at the origin.
    let blocks = monitor.unwrap();
    let ClientBlock::Monitor(m) = &blocks[0] else {
        panic!()
    };
    assert_eq!(m.monitors[0].left, -2048);
    assert_eq!(m.monitors[0].right, -1);
}

#[test]
fn server_core_data_version_and_optional_fields() {
    // 2.2.1.4.2: version, then clientRequestedProtocols and earlyCapabilityFlags, each
    // optional and each requiring the one before it.
    let full = hex("01 0c 10 00  05 00 08 00  03 00 00 00  09 00 00 00");
    let blocks = decode_server_blocks(&full).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Core(ServerCoreData {
            version: 0x0008_0005,
            client_requested_protocols: Some(3),
            early_capability_flags: Some(0x09),
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), full);
    let mid = hex("01 0c 0c 00  04 00 08 00  01 00 00 00");
    let blocks = decode_server_blocks(&mid).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Core(ServerCoreData {
            version: 0x0008_0004,
            client_requested_protocols: Some(1),
            early_capability_flags: None,
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), mid);
    let min = hex("01 0c 08 00  01 00 08 00");
    let blocks = decode_server_blocks(&min).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Core(ServerCoreData {
            version: 0x0008_0001,
            client_requested_protocols: None,
            early_capability_flags: None,
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), min);
    // The flags without the protocols field cannot be encoded.
    assert!(
        encode_server_blocks(&[ServerBlock::Core(ServerCoreData {
            version: 0x0008_0004,
            client_requested_protocols: None,
            early_capability_flags: Some(1),
        })])
        .is_err()
    );
}

#[test]
fn server_security_data_with_and_without_encryption() {
    // 2.2.1.4.3: encryptionMethod, encryptionLevel (NONE 0, LOW 1, CLIENT_COMPATIBLE 2, HIGH 3,
    // FIPS 4), then, unless both are zero, serverRandomLen (0x20), serverCertLen, serverRandom,
    // serverCertificate.
    let random = seq(32, 0xa0, 1);
    let cert = hex("c0 de 01 02 03");
    let wire = cat(&[
        &hex("02 0c 39 00  02 00 00 00  03 00 00 00  20 00 00 00  05 00 00 00"),
        &random,
        &cert,
    ]);
    assert_eq!(wire.len(), 0x39);
    let blocks = decode_server_blocks(&wire).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Security(ServerSecurityData {
            encryption_method: 2,
            encryption_level: 3,
            server_random: random.clone(),
            server_certificate: cert.clone(),
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), wire);
    // Both zero: no length words, no random, no certificate.
    let none = hex("02 0c 0c 00  00 00 00 00  00 00 00 00");
    let blocks = decode_server_blocks(&none).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Security(ServerSecurityData {
            encryption_method: 0,
            encryption_level: 0,
            server_random: vec![],
            server_certificate: vec![],
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), none);
    // Every defined level and method passes through unchanged.
    for (method, level) in [
        (0x01u32, 1u32),
        (0x02, 2),
        (0x08, 3),
        (0x10, 4),
        (0, 1),
        (1, 0),
    ] {
        let sec = ServerBlock::Security(ServerSecurityData {
            encryption_method: method,
            encryption_level: level,
            server_random: random.clone(),
            server_certificate: cert.clone(),
        });
        let bytes = encode_server_blocks(std::slice::from_ref(&sec)).unwrap();
        assert_eq!(&bytes[4..8], method.to_le_bytes());
        assert_eq!(&bytes[8..12], level.to_le_bytes());
        assert_eq!(&bytes[12..16], 0x20u32.to_le_bytes());
        assert_eq!(decode_server_blocks(&bytes).unwrap(), [sec]);
    }
    // serverRandomLen MUST be 0x20.
    let mut bad = wire.clone();
    bad[12] = 0x10;
    assert!(decode_server_blocks(&bad).is_err());
}

#[test]
fn server_network_and_message_channel_blocks() {
    // 2.2.1.4.4: MCSChannelId, channelCount, channelIdArray, and a 2-octet Pad that MUST be
    // present for an odd count so the block is a multiple of 4, and MUST NOT be present for an
    // even count.
    let odd = hex("03 0c 10 00  eb 03  03 00  ec 03 ed 03 ee 03  00 00");
    let blocks = decode_server_blocks(&odd).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: vec![1004, 1005, 1006],
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), odd);
    let even = hex("03 0c 0c 00  eb 03  02 00  ec 03 ed 03");
    let blocks = decode_server_blocks(&even).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Network(ServerNetworkData {
            mcs_channel_id: 1003,
            channel_ids: vec![1004, 1005],
        })]
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), even);
    let none = hex("03 0c 08 00  eb 03  00 00");
    let blocks = decode_server_blocks(&none).unwrap();
    assert_eq!(encode_server_blocks(&blocks).unwrap(), none);
    // The value of the Pad is ignored.
    let padded = hex("03 0c 10 00  eb 03  03 00  ec 03 ed 03 ee 03  ab cd");
    assert_eq!(
        decode_server_blocks(&padded).unwrap(),
        decode_server_blocks(&odd).unwrap()
    );
    // 2.2.1.4.5: SC_MCS_MSGCHANNEL is the header and one 16-bit MCSChannelID; here it is not
    // modelled beyond its type, so it is kept whole and `server_message_channel_id` reads it.
    let msg = hex("04 0c 06 00  ec 03");
    let blocks = decode_server_blocks(&msg).unwrap();
    assert_eq!(
        blocks,
        [ServerBlock::Unknown(UnknownBlock {
            block_type: 0x0c04,
            data: hex("ec 03"),
        })]
    );
    assert_eq!(
        rdpkit::gcc::server_message_channel_id(&blocks),
        Ok(Some(1004))
    );
    assert_eq!(encode_server_blocks(&blocks).unwrap(), msg);
}

#[test]
fn multitransport_blocks_through_gcc_and_redirect() {
    // 2.2.1.3.8 and 2.2.1.4.6: the header and one 32-bit flags word. TRANSPORTTYPE_UDPFECR 0x01,
    // UDPFECL 0x04, UDP_PREFERRED 0x100, SOFTSYNC_TCP_TO_UDP 0x200.
    assert_eq!(redirect::TRANSPORTTYPE_UDPFECR, 0x01);
    assert_eq!(redirect::TRANSPORTTYPE_UDPFECL, 0x04);
    assert_eq!(redirect::TRANSPORTTYPE_UDP_PREFERRED, 0x100);
    assert_eq!(redirect::SOFTSYNC_TCP_TO_UDP, 0x200);
    let client = hex("0a c0 08 00  01 01 00 00");
    assert_eq!(
        decode_client_blocks(&client).unwrap(),
        [ClientBlock::Multitransport(0x01 | 0x100)]
    );
    let server = hex("08 0c 08 00  04 02 00 00");
    assert_eq!(
        decode_server_blocks(&server).unwrap(),
        [ServerBlock::Multitransport(0x04 | 0x200)]
    );
    assert_eq!(
        MultitransportChannelData { flags: 0x101 }.encode(MultitransportSide::Client),
        client
    );
    assert_eq!(
        MultitransportChannelData { flags: 0x204 }.encode(MultitransportSide::Server),
        server
    );
    assert_eq!(
        MultitransportChannelData::decode(&server).unwrap(),
        (
            MultitransportSide::Server,
            MultitransportChannelData { flags: 0x204 }
        )
    );
    assert_eq!(
        MultitransportChannelData::decode(&client).unwrap(),
        (
            MultitransportSide::Client,
            MultitransportChannelData { flags: 0x101 }
        )
    );
    // A bit the specification does not define survives.
    assert_eq!(
        decode_client_blocks(&hex("0a c0 08 00  00 00 00 80")).unwrap(),
        [ClientBlock::Multitransport(0x8000_0000)]
    );
}

// =============================================================================================
// redirect
// =============================================================================================

#[test]
fn redirection_flag_values_2_2_13_1() {
    assert_eq!(redirect::SEC_REDIRECTION_PKT, 0x0400);
    assert_eq!(redirect::LB_TARGET_NET_ADDRESS, 0x0000_0001);
    assert_eq!(redirect::LB_LOAD_BALANCE_INFO, 0x0000_0002);
    assert_eq!(redirect::LB_USERNAME, 0x0000_0004);
    assert_eq!(redirect::LB_DOMAIN, 0x0000_0008);
    assert_eq!(redirect::LB_PASSWORD, 0x0000_0010);
    assert_eq!(redirect::LB_DONTSTOREUSERNAME, 0x0000_0020);
    assert_eq!(redirect::LB_SMARTCARD_LOGON, 0x0000_0040);
    assert_eq!(redirect::LB_NOREDIRECT, 0x0000_0080);
    assert_eq!(redirect::LB_TARGET_FQDN, 0x0000_0100);
    assert_eq!(redirect::LB_TARGET_NETBIOS_NAME, 0x0000_0200);
    assert_eq!(redirect::LB_TARGET_NET_ADDRESSES, 0x0000_0800);
    assert_eq!(redirect::LB_CLIENT_TSV_URL, 0x0000_1000);
    assert_eq!(redirect::LB_SERVER_TSV_CAPABLE, 0x0000_2000);
    assert_eq!(redirect::LB_PASSWORD_IS_PK_ENCRYPTED, 0x0000_4000);
    assert_eq!(redirect::LB_REDIRECTION_GUID, 0x0000_8000);
    assert_eq!(redirect::LB_TARGET_CERTIFICATE, 0x0001_0000);
    assert_eq!(redirect::ELEMENT_TYPE_CERTIFICATE, 32);
    assert_eq!(redirect::ENCODING_TYPE_ASN1_DER, 1);
}

fn utf16z(s: &str) -> Vec<u8> {
    let mut out: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    out.extend_from_slice(&[0, 0]);
    out
}

fn lv(data: &[u8]) -> Vec<u8> {
    cat(&[&u32::try_from(data.len()).unwrap().to_le_bytes(), data])
}

#[test]
fn server_redirection_packet_first_seven_fields_in_table_order() {
    // 2.2.13.1 field order: Flags (0x0400), Length, SessionID, RedirFlags, then, each only when
    // its flag is set: TargetNetAddress, LoadBalanceInfo, UserName, Domain, Password,
    // TargetFQDN, TargetNetBiosName (then TsvUrl, RedirectionGuid, TargetCertificate,
    // TargetNetAddresses, Pad).
    let addr = utf16z("10.0.0.7");
    let lbi = b"cookie".to_vec();
    let user = utf16z("bob");
    let domain = utf16z("D");
    let pw = utf16z("pw");
    let fqdn = utf16z("h.ex");
    let nb = utf16z("H");
    let wire = cat(&[
        &hex("00 04 60 00  2a 00 00 00  1f 03 00 00"),
        &lv(&addr),
        &lv(&lbi),
        &lv(&user),
        &lv(&domain),
        &lv(&pw),
        &lv(&fqdn),
        &lv(&nb),
    ]);
    assert_eq!(wire.len(), 0x60);
    let p = ServerRedirectionPacket::decode(&wire).unwrap();
    assert_eq!(p.session_id, 42);
    assert_eq!(p.modifiers, 0);
    assert_eq!(
        p.redir_flags(),
        0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x100 | 0x200
    );
    assert_eq!(p.target_net_address.as_deref(), Some(&addr[..]));
    assert_eq!(
        p.load_balance_info.as_ref().map(Secret::expose),
        Some(&lbi[..])
    );
    assert_eq!(p.user_name.as_ref().map(Secret::expose), Some(&user[..]));
    assert_eq!(p.domain.as_deref(), Some(&domain[..]));
    assert_eq!(p.password.as_ref().map(Secret::expose), Some(&pw[..]));
    assert_eq!(p.target_fqdn.as_deref(), Some(&fqdn[..]));
    assert_eq!(p.target_netbios_name.as_deref(), Some(&nb[..]));
    assert_eq!(p.tsv_url, None);
    assert_eq!(p.redirection_guid, None);
    assert_eq!(p.target_certificate, None);
    assert_eq!(p.target_net_addresses, None);
    assert_eq!(p.pad, None);
    assert_eq!(redirect::decode_unicode_string(&addr).unwrap(), "10.0.0.7");
    assert_eq!(p.encode().unwrap(), wire);
    // What Debug prints must not hold the credential octets.
    let shown = format!("{p:?}");
    assert!(!shown.contains("bob") && !shown.contains("98") && !shown.contains("112"));
}

#[test]
fn server_redirection_packet_late_fields_modifiers_and_pad() {
    // The wire order puts TargetNetAddresses (flag 0x0800) after TsvUrl (0x1000), the
    // RedirectionGuid (0x8000) and the TargetCertificate (0x10000), so flag order and wire
    // order differ. Modifier flags that carry no field: LB_SMARTCARD_LOGON 0x40,
    // LB_PASSWORD_IS_PK_ENCRYPTED 0x4000, LB_SERVER_TSV_CAPABLE 0x2000.
    let inner = cat(&[&hex("02 00 00 00"), &lv(&utf16z("1")), &lv(&utf16z("2"))]);
    assert_eq!(inner.len(), 20);
    let pad = hex("01 02 03 04 05 06 07 08");
    let wire = cat(&[
        &hex("00 04 44 00  2a 00 00 00  40 f8 01 00"),
        &lv(&utf16z("u")),
        &lv(&utf16z("g")),
        &lv(&utf16z("c")),
        &lv(&inner),
        &pad,
    ]);
    assert_eq!(wire.len(), 0x44);
    let p = ServerRedirectionPacket::decode(&wire).unwrap();
    assert_eq!(p.modifiers, 0x40 | 0x4000 | 0x2000);
    assert_eq!(p.tsv_url.as_deref(), Some(&utf16z("u")[..]));
    assert_eq!(p.redirection_guid.as_deref(), Some(&utf16z("g")[..]));
    assert_eq!(p.target_certificate.as_deref(), Some(&utf16z("c")[..]));
    assert_eq!(p.target_net_addresses, Some(vec![utf16z("1"), utf16z("2")]));
    assert_eq!(p.pad, Some(arr::<8>(&pad)));
    assert_eq!(p.redir_flags(), 0x1_f840);
    assert_eq!(p.encode().unwrap(), wire);
    // The Length counts the whole structure, so a Length that is too small is a truncation or
    // a refusal, never a quiet success.
    let mut short = wire.clone();
    short[2] = 0x40;
    assert!(ServerRedirectionPacket::decode(&short).is_err());
    // Flags MUST be 0x0400.
    let mut wrong = wire.clone();
    wrong[1] = 0x00;
    assert!(ServerRedirectionPacket::decode(&wrong).is_err());
}

#[test]
fn enhanced_security_server_redirection_pdu_2_2_13_3_1() {
    // Share Control Header (totalLength, pduType = type 0xA | PDUVersion 0 << 4, pduSource),
    // pad2Octets, the packet, an optional pad1Octet.
    let packet = cat(&[
        &hex("00 04 1c 00  07 00 00 00  05 00 00 00"),
        &lv(&utf16z("a")),
        &lv(&utf16z("b")),
    ]);
    assert_eq!(packet.len(), 0x1c);
    let wire = cat(&[&hex("25 00 0a 00 ea 03  aa bb"), &packet, &hex("cc")]);
    assert_eq!(wire.len(), 0x25);
    assert_eq!(redirect::SEC_REDIRECTION_PKT, 0x400);
    let pdu = EnhancedServerRedirection::decode(&wire).unwrap();
    assert_eq!(pdu.pdu_source, 0x03ea);
    assert_eq!(pdu.pad2, [0xaa, 0xbb]);
    assert_eq!(pdu.pad1, Some(0xcc));
    assert_eq!(pdu.packet.session_id, 7);
    assert_eq!(
        pdu.packet.target_net_address.as_deref(),
        Some(&utf16z("a")[..])
    );
    assert_eq!(
        pdu.packet.user_name.as_ref().map(Secret::expose),
        Some(&utf16z("b")[..])
    );
    assert_eq!(pdu.encode().unwrap(), wire);
    // Without pad1Octet.
    let no_pad1 = cat(&[&hex("24 00 0a 00 ea 03  aa bb"), &packet]);
    let pdu = EnhancedServerRedirection::decode(&no_pad1).unwrap();
    assert_eq!(pdu.pad1, None);
    assert_eq!(pdu.encode().unwrap(), no_pad1);
    // PDUVersion MUST be zero (0x0010 is the usual version 1 in other PDUs) and the type MUST be 0xA.
    let mut v1 = no_pad1.clone();
    v1[2] = 0x1a;
    assert!(EnhancedServerRedirection::decode(&v1).is_err());
    let mut wrong_type = no_pad1.clone();
    wrong_type[2] = 0x07;
    assert!(EnhancedServerRedirection::decode(&wrong_type).is_err());
}

#[test]
fn target_certificate_container_2_2_13_1_2() {
    // CERTIFICATE_META_ELEMENT: type, encoding, elementSize, elementData; only type 32 with
    // encoding 1 is the X.509 certificate, the rest SHOULD be ignored.
    let wire = cat(&[
        &hex("07 00 00 00  09 00 00 00  02 00 00 00  aa bb"),
        &hex("20 00 00 00  01 00 00 00  03 00 00 00  30 03 02"),
        &hex("20 00 00 00  02 00 00 00  01 00 00 00  ee"),
    ]);
    let elements = redirect::decode_certificate_container(&wire).unwrap();
    assert_eq!(
        elements,
        [
            CertificateMetaElement {
                element_type: 7,
                encoding: 9,
                data: hex("aa bb")
            },
            CertificateMetaElement {
                element_type: 32,
                encoding: 1,
                data: hex("30 03 02")
            },
            CertificateMetaElement {
                element_type: 32,
                encoding: 2,
                data: hex("ee")
            },
        ]
    );
    assert_eq!(
        redirect::certificate_der(&elements),
        Some(&hex("30 03 02")[..])
    );
    assert_eq!(
        redirect::encode_certificate_container(&elements).unwrap(),
        wire
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one table row per message
fn autodetect_type_ids_and_request_layouts() {
    assert_eq!(redirect::TYPE_ID_AUTODETECT_REQUEST, 0x00);
    assert_eq!(redirect::TYPE_ID_AUTODETECT_RESPONSE, 0x01);
    // headerLength, headerTypeId, sequenceNumber (LE), requestType (LE), then the rest.
    let cases: Vec<(AutoDetectRequest, Vec<u8>)> = vec![
        (
            AutoDetectRequest::RttRequest {
                sequence_number: 0x0102,
                kind: RttRequestKind::Continuous,
            },
            hex("06 00 02 01 01 00"),
        ),
        (
            AutoDetectRequest::RttRequest {
                sequence_number: 0x0102,
                kind: RttRequestKind::ConnectTime,
            },
            hex("06 00 02 01 01 10"),
        ),
        (
            AutoDetectRequest::BwStart {
                sequence_number: 3,
                kind: BwStartKind::Continuous,
            },
            hex("06 00 03 00 14 00"),
        ),
        (
            AutoDetectRequest::BwStart {
                sequence_number: 3,
                kind: BwStartKind::LossyUdp,
            },
            hex("06 00 03 00 14 01"),
        ),
        (
            AutoDetectRequest::BwStart {
                sequence_number: 3,
                kind: BwStartKind::ConnectTime,
            },
            hex("06 00 03 00 14 10"),
        ),
        (
            AutoDetectRequest::BwPayload {
                sequence_number: 1,
                payload: hex("aa bb cc"),
            },
            hex("08 00 01 00 02 00 03 00 aa bb cc"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 0x1234,
                kind: BwStopKind::ConnectTime {
                    payload: hex("11 22"),
                },
            },
            hex("08 00 34 12 2b 00 02 00 11 22"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 9,
                kind: BwStopKind::Continuous,
            },
            hex("06 00 09 00 29 04"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 9,
                kind: BwStopKind::LossyUdp,
            },
            hex("06 00 09 00 29 06"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::BaseAndAverageRtt {
                    base_rtt: 0x10,
                    average_rtt: 0x20,
                },
            },
            hex("0e 00 05 00 40 08  10 00 00 00  20 00 00 00"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::BandwidthAndAverageRtt {
                    bandwidth: 0x0102_0304,
                    average_rtt: 0x20,
                },
            },
            hex("0e 00 05 00 80 08  04 03 02 01  20 00 00 00"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::All {
                    base_rtt: 1,
                    bandwidth: 2,
                    average_rtt: 3,
                },
            },
            hex("12 00 05 00 c0 08  01 00 00 00  02 00 00 00  03 00 00 00"),
        ),
    ];
    for (msg, wire) in cases {
        assert_eq!(msg.encode().unwrap(), wire, "{msg:?}");
        assert_eq!(AutoDetectRequest::decode(&wire).unwrap(), msg);
    }
    // headerLength is fixed per message: 0x0E and 0x12 for the Network Characteristics Result,
    // 06 for an RTT request.
    assert!(
        AutoDetectRequest::decode(&hex(
            "12 00 05 00 40 08  10 00 00 00  20 00 00 00  00 00 00 00"
        ))
        .is_err()
    );
    assert!(
        AutoDetectRequest::decode(&hex(
            "0e 00 05 00 c0 08  01 00 00 00  02 00 00 00  03 00 00 00"
        ))
        .is_err()
    );
    assert!(AutoDetectRequest::decode(&hex("0e 00 01 00 01 00")).is_err());
    // The connect-time stop needs payloadLength greater than zero.
    assert!(AutoDetectRequest::decode(&hex("08 00 01 00 2b 00 00 00")).is_err());
    // A response type in a request header is not a request.
    assert!(AutoDetectRequest::decode(&hex("06 01 01 00 01 00")).is_err());
}

#[test]
fn autodetect_response_layouts() {
    let cases: Vec<(AutoDetectResponse, Vec<u8>)> = vec![
        (
            AutoDetectResponse::RttResponse {
                sequence_number: 0x0102,
            },
            hex("06 01 02 01 00 00"),
        ),
        (
            AutoDetectResponse::BwResults {
                sequence_number: 4,
                kind: BwResultsKind::ConnectTime,
                time_delta: 0x0102_0304,
                byte_count: 0x10,
            },
            hex("0e 01 04 00 03 00  04 03 02 01  10 00 00 00"),
        ),
        (
            AutoDetectResponse::BwResults {
                sequence_number: 4,
                kind: BwResultsKind::Continuous,
                time_delta: 7,
                byte_count: 9,
            },
            hex("0e 01 04 00 0b 00  07 00 00 00  09 00 00 00"),
        ),
        (
            AutoDetectResponse::NetCharSync {
                sequence_number: 6,
                bandwidth: 100,
                rtt: 31,
            },
            hex("0e 01 06 00 18 00  64 00 00 00  1f 00 00 00"),
        ),
    ];
    for (msg, wire) in cases {
        assert_eq!(msg.encode(), wire, "{msg:?}");
        assert_eq!(AutoDetectResponse::decode(&wire).unwrap(), msg);
    }
    // headerLength 06 for the RTT response, 0E for the other two.
    assert!(AutoDetectResponse::decode(&hex("0e 01 02 01 00 00")).is_err());
    assert!(
        AutoDetectResponse::decode(&hex("06 01 04 00 0b 00  07 00 00 00  09 00 00 00")).is_err()
    );
}

#[test]
fn multitransport_pdus_and_heartbeat() {
    // 2.2.15.1: requestId, requestedProtocol (16 bits: 0x01 UDPFECR, 0x02 UDPFECL), reserved
    // (16 bits, zero), securityCookie (16 octets).
    let cookie = seq(16, 0x10, 1);
    let req = cat(&[&hex("78 56 34 12  02 00  00 00"), &cookie]);
    let decoded = InitiateMultitransportRequest::decode(&req).unwrap();
    assert_eq!(decoded.request_id, 0x1234_5678);
    assert_eq!(decoded.requested_protocol, RequestedProtocol::UdpFecLossy);
    assert_eq!(decoded.security_cookie, SecurityCookie(arr::<16>(&cookie)));
    assert_eq!(decoded.encode(), req);
    let req1 = cat(&[&hex("01 00 00 00  01 00  00 00"), &cookie]);
    let decoded = InitiateMultitransportRequest::decode(&req1).unwrap();
    assert_eq!(
        decoded.requested_protocol,
        RequestedProtocol::UdpFecReliable
    );
    assert_eq!(decoded.encode(), req1);
    assert_eq!(redirect::SEC_TRANSPORT_REQ, 0x0002);
    assert_eq!(redirect::SEC_TRANSPORT_RSP, 0x0004);
    // reserved MUST be zero; 0x03 is not a protocol.
    assert!(
        InitiateMultitransportRequest::decode(&cat(&[&hex("01 00 00 00 01 00 01 00"), &cookie]))
            .is_err()
    );
    assert!(
        InitiateMultitransportRequest::decode(&cat(&[&hex("01 00 00 00 03 00 00 00"), &cookie]))
            .is_err()
    );

    // 2.2.15.2: requestId, hrResponse (S_OK 0, E_ABORT 0x80004004).
    let ok = hex("78 56 34 12  00 00 00 00");
    let abort = hex("78 56 34 12  04 40 00 80");
    let r = InitiateMultitransportResponse::decode(&ok).unwrap();
    assert_eq!(
        (r.request_id, r.result),
        (0x1234_5678, MultitransportResult::Ok)
    );
    assert_eq!(r.encode(), ok);
    let r = InitiateMultitransportResponse::decode(&abort).unwrap();
    assert_eq!(r.result, MultitransportResult::Abort);
    assert_eq!(r.encode(), abort);
    assert_eq!(redirect::HR_S_OK, 0);
    assert_eq!(redirect::HR_E_ABORT, 0x8000_4004);
    assert!(InitiateMultitransportResponse::decode(&hex("78 56 34 12  01 00 00 00")).is_err());

    // 2.2.16.1: reserved (zero), period, count1, count2. SEC_HEARTBEAT 0x4000.
    assert_eq!(info::SEC_HEARTBEAT, 0x4000);
    let hb = HeartbeatPdu::decode(&hex("00 05 03 02")).unwrap();
    assert_eq!((hb.period, hb.count1, hb.count2), (5, 3, 2));
    assert_eq!(hb.encode(), [0x00, 0x05, 0x03, 0x02]);
    assert!(HeartbeatPdu::decode(&hex("01 05 03 02")).is_err());
}

// =============================================================================================
// security and info
// =============================================================================================

#[test]
fn security_header_flag_values_2_2_8_1_1_2_1() {
    assert_eq!(info::SEC_EXCHANGE_PKT, 0x0001);
    assert_eq!(info::SEC_TRANSPORT_REQ, 0x0002);
    assert_eq!(info::SEC_TRANSPORT_RSP, 0x0004);
    assert_eq!(info::SEC_ENCRYPT, 0x0008);
    assert_eq!(info::SEC_RESET_SEQNO, 0x0010);
    assert_eq!(info::SEC_IGNORE_SEQNO, 0x0020);
    assert_eq!(info::SEC_INFO_PKT, 0x0040);
    assert_eq!(info::SEC_LICENSE_PKT, 0x0080);
    // SEC_LICENSE_ENCRYPT_CS and SEC_LICENSE_ENCRYPT_SC are both 0x0200.
    assert_eq!(info::SEC_LICENSE_ENCRYPT, 0x0200);
    assert_eq!(info::SEC_REDIRECTION_PKT, 0x0400);
    assert_eq!(info::SEC_SECURE_CHECKSUM, 0x0800);
    assert_eq!(info::SEC_AUTODETECT_REQ, 0x1000);
    assert_eq!(info::SEC_AUTODETECT_RSP, 0x2000);
    assert_eq!(info::SEC_HEARTBEAT, 0x4000);
    assert_eq!(info::SEC_FLAGSHI_VALID, 0x8000);
    // 2.2.8.1.1.2.3: the FIPS header is 16 octets (length 0x0010), version TSFIPS_VERSION1 = 1.
    assert_eq!(info::FIPS_HEADER_LEN, 0x0010);
    assert_eq!(info::TSFIPS_VERSION1, 1);
}

#[test]
fn security_header_forms_2_2_8_1_1_2_1_to_3() {
    // Basic: flags, flagsHi. Non-FIPS (TS_SECURITY_HEADER1): + dataSignature (8).
    // FIPS (TS_SECURITY_HEADER2): + length (0x0010), version, padlen, dataSignature (8).
    let sig = seq(8, 0x70, 1);
    let basic = hex("48 00 12 34");
    let (h, rest) = SecurityHeader::decode(&basic, HeaderForm::Basic).unwrap();
    assert_eq!((h.flags, h.flags_hi, h.mac), (0x48, 0x3412, Mac::None));
    assert_eq!(rest, []);
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, basic);

    let non_fips = cat(&[&hex("08 80 00 00"), &sig]);
    let (h, rest) = SecurityHeader::decode(&non_fips, HeaderForm::NonFips).unwrap();
    assert_eq!(h.flags, 0x8008);
    assert_eq!(h.mac, Mac::NonFips(arr::<8>(&sig)));
    assert_eq!(rest, []);
    assert_eq!(h.encoded_len(), 12);
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, non_fips);

    let fips = cat(&[&hex("08 00 00 00  10 00  01  05"), &sig]);
    let (h, rest) = SecurityHeader::decode(&fips, HeaderForm::Fips).unwrap();
    assert_eq!(
        h.mac,
        Mac::Fips {
            version: 1,
            pad_len: 5,
            data_signature: arr::<8>(&sig)
        }
    );
    assert_eq!(rest, []);
    assert_eq!(h.encoded_len(), 16);
    let mut out = Vec::new();
    h.encode_into(&mut out);
    assert_eq!(out, fips);
    // length MUST be 0x0010.
    let bad = cat(&[&hex("08 00 00 00  11 00  01  05"), &sig]);
    assert!(SecurityHeader::decode(&bad, HeaderForm::Fips).is_err());
    // The header form follows the encryption method and SEC_ENCRYPT (2.2.15.1 and 2.2.16.1 lists).
    assert_eq!(HeaderForm::select(2, 0).unwrap(), HeaderForm::Basic);
    for method in [0x01, 0x02, 0x08] {
        assert_eq!(
            HeaderForm::select(method, 0x08).unwrap(),
            HeaderForm::NonFips
        );
    }
    assert_eq!(HeaderForm::select(0x10, 0x08).unwrap(), HeaderForm::Fips);
}

#[test]
fn security_exchange_pdu_user_data_2_2_1_10_1() {
    // TS_SECURITY_PACKET: basicSecurityHeader (SEC_EXCHANGE_PKT 0x0001, and 0x0200 when the
    // client can process encrypted licensing), length, encryptedClientRandom; the length
    // counts the 8 octets of rear padding the 4.1.9 dump shows (userData 80 = 4 + 4 + 72).
    let random = seq(64, 0x10, 1);
    let wire = cat(&[&hex("01 02 00 00"), &hex("48 00 00 00"), &random, &zeros(8)]);
    assert_eq!(wire.len(), 80);
    let sx = SecurityExchange::decode(&wire).unwrap();
    assert!(sx.license_encrypt);
    assert_eq!(sx.encrypted_client_random, random);
    assert_eq!(sx.encode().unwrap(), wire);
    let plain = cat(&[
        &hex("01 00 00 00"),
        &hex("24 00 00 00"),
        &random[..28],
        &zeros(8),
    ]);
    let sx = SecurityExchange::decode(&plain).unwrap();
    assert!(!sx.license_encrypt);
    assert_eq!(sx.encrypted_client_random, random[..28]);
    assert_eq!(sx.encode().unwrap(), plain);
    // Without SEC_EXCHANGE_PKT it is not a Security Exchange.
    assert!(SecurityExchange::decode(&cat(&[&hex("00 02 00 00 08 00 00 00"), &zeros(8)])).is_err());
    // The whole PDU as an MCS Send Data Request on channel 1003 (2.2.1.10).
    let pdu = McsPdu::SendData {
        indication: false,
        initiator: 1010,
        channel_id: 1003,
        data_priority: 1,
        segmentation: 3,
        user_data: wire.clone(),
    };
    let packet = pdu.to_packet().unwrap();
    assert_eq!(&packet[..12], hex("03 00 00 5e  02 f0 80  64 00 09 03 eb"));
    assert_eq!(&packet[12..14], hex("70 50"));
    assert_eq!(&packet[14..], wire);
}

#[test]
fn encryption_method_values_2_2_1_4_3() {
    // ENCRYPTION_METHOD_40BIT 1, 128BIT 2, 56BIT 8, FIPS 0x10; NONE (0) is not a method.
    assert_eq!(EncryptionMethod::from_u32(0), None);
    assert_eq!(EncryptionMethod::from_u32(1), Some(EncryptionMethod::Bit40));
    assert_eq!(
        EncryptionMethod::from_u32(2),
        Some(EncryptionMethod::Bit128)
    );
    assert_eq!(EncryptionMethod::from_u32(8), Some(EncryptionMethod::Bit56));
    assert_eq!(
        EncryptionMethod::from_u32(0x10),
        Some(EncryptionMethod::Fips)
    );
    for v in [3u32, 4, 5, 6, 7, 9, 0x11, 0x20, 0x1b] {
        assert_eq!(EncryptionMethod::from_u32(v), None, "{v:#x}");
    }
    assert_eq!(EncryptionMethod::Bit40.to_u32(), 1);
    assert_eq!(EncryptionMethod::Bit128.to_u32(), 2);
    assert_eq!(EncryptionMethod::Bit56.to_u32(), 8);
    assert_eq!(EncryptionMethod::Fips.to_u32(), 0x10);
    // 5.3.7.1: keys are replaced after 4,096 packets.
    assert_eq!(KEY_UPDATE_INTERVAL, 4096);
}

/// `SaltedHash(S, I) = MD5(S + SHA(I + S + ClientRandom + ServerRandom))` (5.3.5.1).
fn salted_hash(s: &[u8], i: &[u8], cr: &[u8], sr: &[u8]) -> Vec<u8> {
    let inner = sha1(&cat(&[i, s, cr, sr]));
    md5(&cat(&[s, &inner])).to_vec()
}

#[test]
fn session_keys_5_3_5_1_rederived_from_the_text() {
    let cr = seq(32, 0x11, 5);
    let sr = seq(32, 0xe0, 3);
    // PreMasterSecret = First192Bits(ClientRandom) + First192Bits(ServerRandom).
    let pre = cat(&[&cr[..24], &sr[..24]]);
    // MasterSecret = PreMasterHash(0x41) + PreMasterHash(0x4242) + PreMasterHash(0x434343).
    let master = cat(&[
        &salted_hash(&pre, &[0x41], &cr, &sr),
        &salted_hash(&pre, &[0x42, 0x42], &cr, &sr),
        &salted_hash(&pre, &[0x43, 0x43, 0x43], &cr, &sr),
    ]);
    assert_eq!(master.len(), 48);
    // SessionKeyBlob = MasterHash(0x58) + MasterHash(0x5959) + MasterHash(0x5A5A5A).
    let blob = cat(&[
        &salted_hash(&master, &[0x58], &cr, &sr),
        &salted_hash(&master, &[0x59, 0x59], &cr, &sr),
        &salted_hash(&master, &[0x5a, 0x5a, 0x5a], &cr, &sr),
    ]);
    // MACKey128 = First128Bits(SessionKeyBlob); FinalHash(K) = MD5(K + ClientRandom + ServerRandom).
    let mac128 = blob[..16].to_vec();
    let final_hash = |k: &[u8]| md5(&cat(&[k, &cr, &sr])).to_vec();
    let server_encrypt = final_hash(&blob[16..32]); // Second128Bits
    let server_decrypt = final_hash(&blob[32..48]); // Third128Bits
    // The client uses the server's decrypt key to encrypt and its encrypt key to decrypt the
    // same streams.
    let client_encrypt = server_decrypt.clone();

    let cr32: [u8; 32] = arr(&cr);
    let sr32: [u8; 32] = arr(&sr);
    // Table 1: 40-bit salt 0xD1 0x26 0x9E (3 octets) over Last40Bits(First64Bits(key)); 56-bit
    // salt 0xD1 (1 octet) over Last56Bits(First64Bits(key)); 128-bit unsalted, 16-octet key.
    let salt = |method: EncryptionMethod, key: &[u8]| -> Vec<u8> {
        match method {
            EncryptionMethod::Bit40 => cat(&[&[0xd1, 0x26, 0x9e], &key[3..8]]),
            EncryptionMethod::Bit56 => cat(&[&[0xd1], &key[1..8]]),
            _ => key[..16].to_vec(),
        }
    };
    for method in [
        EncryptionMethod::Bit40,
        EncryptionMethod::Bit56,
        EncryptionMethod::Bit128,
    ] {
        let keys = derive_session_keys(method, &cr32, &sr32).unwrap();
        let want_len = if method == EncryptionMethod::Bit128 {
            16
        } else {
            8
        };
        assert_eq!(keys.mac_key().len(), want_len, "{method:?}");
        assert_eq!(keys.mac_key(), salt(method, &mac128), "{method:?} MAC key");
        assert_eq!(
            keys.client_to_server_key(),
            salt(method, &client_encrypt),
            "{method:?} client encrypt key"
        );
        assert_eq!(
            keys.server_to_client_key(),
            salt(method, &server_encrypt),
            "{method:?} server encrypt key"
        );
    }
    // FIPS has its own derivation (5.3.5.2).
    assert!(derive_session_keys(EncryptionMethod::Fips, &cr32, &sr32).is_err());
}

#[test]
fn mac_signature_5_3_6_1_and_5_3_6_1_1_rederived_from_the_text() {
    // Pad1 = 0x36 repeated 40 times (320 bits), Pad2 = 0x5C repeated 48 times (384 bits).
    let pad1 = [0x36u8; 40];
    let pad2 = [0x5cu8; 48];
    let mac_key = seq(16, 0x21, 7);
    let data = seq(37, 0x03, 11);
    let len_le = 37u32.to_le_bytes();
    // SHAComponent = SHA(MACKeyN + Pad1 + DataLength + Data); MACSignature = First64Bits(MD5(MACKeyN + Pad2 + SHAComponent)).
    let sha = sha1(&cat(&[&mac_key, &pad1, &len_le, &data]));
    let want = md5(&cat(&[&mac_key, &pad2, &sha]));
    assert_eq!(mac_signature(&mac_key, &data, None).unwrap(), want[..8]);
    // Salted: EncryptionCount (LE32) appended after Data inside the SHA component.
    for count in [0u32, 42, 0x0102_0304] {
        let sha = sha1(&cat(&[
            &mac_key,
            &pad1,
            &len_le,
            &data,
            &count.to_le_bytes(),
        ]));
        let want = md5(&cat(&[&mac_key, &pad2, &sha]));
        assert_eq!(
            mac_signature(&mac_key, &data, Some(count)).unwrap(),
            want[..8],
            "count {count}"
        );
    }
    // The 8-octet key of the 40 and 56-bit methods works the same way.
    let short_key = seq(8, 0xd1, 3);
    let sha = sha1(&cat(&[&short_key, &pad1, &len_le, &data]));
    let want = md5(&cat(&[&short_key, &pad2, &sha]));
    assert_eq!(mac_signature(&short_key, &data, None).unwrap(), want[..8]);
}

/// HMAC per RFC 2104 section 2 with SHA-1 (B = 64): H(K xor opad, H(K xor ipad, text)).
fn hmac_sha1_rfc2104(key: &[u8], text: &[u8]) -> [u8; 20] {
    let mut k = key.to_vec();
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = sha1(&cat(&[&ipad, text]));
    sha1(&cat(&[&opad, &inner]))
}

/// The key expansion of 5.3.5.2 as the text words it: reverse every byte, insert a zero bit after
/// every seventh bit, reverse every byte, then give every byte odd parity by its low bit.
fn expand_per_text(key: &[u8; 21]) -> [u8; 24] {
    let mut bits: Vec<u8> = Vec::new();
    for b in key {
        let r = b.reverse_bits();
        for j in (0..8).rev() {
            bits.push((r >> j) & 1);
        }
    }
    assert_eq!(bits.len(), 168);
    let mut with_zeros: Vec<u8> = Vec::new();
    for group in bits.chunks(7) {
        with_zeros.extend_from_slice(group);
        with_zeros.push(0);
    }
    assert_eq!(with_zeros.len(), 192);
    let mut out = [0u8; 24];
    for (i, chunk) in with_zeros.chunks(8).enumerate() {
        let mut byte = 0u8;
        for bit in chunk {
            byte = (byte << 1) | bit;
        }
        let mut v = byte.reverse_bits();
        if v.count_ones() % 2 == 0 {
            v ^= 1;
        }
        out[i] = v;
    }
    out
}

#[test]
fn fips_key_expansion_5_3_5_2_text_example_and_rederivation() {
    // The worked example of 5.3.5.2: key D1 5E C4 7E DA ... expands to 51 3D 11 76 27 before
    // the parity step and 51 3D 10 76 26 after it.
    let mut key = [0u8; 21];
    key[..5].copy_from_slice(&[0xd1, 0x5e, 0xc4, 0x7e, 0xda]);
    let out = expand_fips_key(&key);
    assert_eq!(out[..5], [0x51, 0x3d, 0x10, 0x76, 0x26]);
    assert_eq!(out, expand_per_text(&key));
    // Every output octet has odd parity, over a spread of keys.
    for start in [0u8, 0x33, 0x80, 0xfe] {
        let k: [u8; 21] = arr(&seq(21, start, 13));
        let e = expand_fips_key(&k);
        assert_eq!(e, expand_per_text(&k), "key from {start:#x}");
        assert!(e.iter().all(|b| b.count_ones() % 2 == 1));
    }
}

#[test]
fn fips_keys_and_signature_5_3_5_2_and_5_3_6_2_rederived() {
    let cr = seq(32, 0x05, 9);
    let sr = seq(32, 0xc0, 4);
    // ClientEncryptKeyT = SHA(Last128Bits(CR) + Last128Bits(SR)); ClientDecryptKeyT =
    // SHA(First128Bits(CR) + First128Bits(SR)); each gets its first 8 bits appended (168 bits).
    let client_encrypt_t = sha1(&cat(&[&cr[16..], &sr[16..]]));
    let client_decrypt_t = sha1(&cat(&[&cr[..16], &sr[..16]]));
    let ext = |t: &[u8; 20]| {
        let mut k = [0u8; 21];
        k[..20].copy_from_slice(t);
        k[20] = t[0];
        expand_per_text(&k)
    };
    // HMACKey = SHA(ClientDecryptKeyT + ClientEncryptKeyT) on the client; the server computes
    // SHA(ServerEncryptKeyT + ServerDecryptKeyT), the same two inputs in the same order.
    let hmac_key = sha1(&cat(&[&client_decrypt_t, &client_encrypt_t]));
    let keys = derive_fips_keys(&arr(&cr), &arr(&sr));
    assert_eq!(keys.client_to_server, ext(&client_encrypt_t));
    assert_eq!(keys.server_to_client, ext(&client_decrypt_t));
    assert_eq!(keys.hmac, hmac_key);

    // 5.3.6.2: MACSignature = First64Bits(HMAC(HMACKey, Data + EncryptionCount)).
    let data = seq(45, 0x40, 3);
    for count in [0u32, 1, 4095, 0xdead_beef] {
        let full = hmac_sha1_rfc2104(&hmac_key, &cat(&[&data, &count.to_le_bytes()]));
        assert_eq!(
            fips_signature(&hmac_key, &data, count),
            full[..8],
            "count {count}"
        );
    }
    // The initialization vector of 5.3.6.2.
    assert_eq!(FIPS_IV, [0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]);
}

#[test]
fn triple_des_against_sp_800_67_appendix_b() {
    // SP 800-67 (2004) Appendix B: keying option 1, ECB; TDEA forward = F_Key3(I_Key2(F_Key1(d))).
    let k1 = arr::<8>(&hex("01 23 45 67 89 AB CD EF"));
    let k2 = arr::<8>(&hex("23 45 67 89 AB CD EF 01"));
    let k3 = arr::<8>(&hex("45 67 89 AB CD EF 01 23"));
    let steps: [[[u8; 8]; 4]; 3] = [
        [
            arr(&hex("54 68 65 20 71 75 66 63")), // P1 as printed in Appendix B
            arr(&hex("A2 8E 91 72 4C 4B BA 31")), // after DEA1
            arr(&hex("5A 2E A7 F9 83 A2 F5 3F")), // after DEA2
            arr(&hex("A8 26 FD 8C E5 3B 85 5F")), // C1
        ],
        [
            arr(&hex("6B 20 62 72 6F 77 6E 20")), // "k brown "
            arr(&hex("16 7E 47 EC 24 F7 1D 63")),
            arr(&hex("EA 14 1A 7D D6 97 01 F0")),
            arr(&hex("CC E2 1C 81 12 25 6F E6")),
        ],
        [
            arr(&hex("66 6F 78 20 6A 75 6D 70")), // "fox jump"
            arr(&hex("2C 1A 91 72 34 42 53 65")),
            arr(&hex("80 59 EE 82 12 E2 2A 79")),
            arr(&hex("68 D5 C0 5D D9 B6 B9 00")),
        ],
    ];
    // The printed hex of P1 is 5468652071756663, whose ASCII is "The qufc"; the text beside it
    // says "The quic" (69 for the i). The printed ciphertexts were computed from the printed hex,
    // so the hex is used: the label is an inconsistency in the publication, not in the crate.
    assert_eq!(&steps[0][0][..6], b"The qu");
    let d1 = Des::new(&k1);
    let d2 = Des::new(&k2);
    let d3 = Des::new(&k3);
    let key24: [u8; 24] = arr(&cat(&[&k1, &k2, &k3]));
    let tdea = TripleDes::new(&key24);
    for [p, after1, after2, c] in steps {
        assert_eq!(d1.encrypt_block(p), after1);
        assert_eq!(d2.decrypt_block(after1), after2);
        assert_eq!(d3.encrypt_block(after2), c);
        assert_eq!(tdea.encrypt_block(p), c);
        // B.2: the inverse cipher O = I_Key1(F_Key2(I_Key3(d))).
        assert_eq!(d3.decrypt_block(c), after2);
        assert_eq!(d2.encrypt_block(after2), after1);
        assert_eq!(d1.decrypt_block(after1), p);
        assert_eq!(tdea.decrypt_block(c), p);
    }
    // CBC (5.3.6.2 uses CBC with FIPS_IV): C_i = TDEA(P_i xor C_(i-1)), chained from the IV.
    let plain = hex("54 68 65 20 71 75 66 63  6B 20 62 72 6F 77 6E 20  66 6F 78 20 6A 75 6D 70");
    let mut prev = FIPS_IV;
    let mut want = Vec::new();
    for block in plain.chunks(8) {
        let mut x = [0u8; 8];
        for i in 0..8 {
            x[i] = block[i] ^ prev[i];
        }
        prev = tdea.encrypt_block(x);
        want.extend_from_slice(&prev);
    }
    assert_eq!(tdea.cbc_encrypt(FIPS_IV, &plain).unwrap(), want);
    assert_eq!(tdea.cbc_decrypt(FIPS_IV, &want).unwrap(), plain);
    // With an all-zero IV the first block of the chain is the ECB block of Appendix B.
    let zero_iv = tdea.cbc_encrypt([0; 8], &plain[..8]).unwrap();
    assert_eq!(zero_iv, hex("A8 26 FD 8C E5 3B 85 5F"));
    assert!(tdea.cbc_encrypt(FIPS_IV, &plain[..7]).is_err());
}
