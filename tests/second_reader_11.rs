//! Second independent reading, part 11 (see `docs/notes/second-reader.md`): the PDUs the server
//! modules SEND. The connection sequence of `server_session` (MS-RDPBCGR 2.2.1.2, 2.2.1.4, 2.2.1.6,
//! 2.2.1.8, 2.2.1.12, 2.2.1.13.1, 2.2.1.19 to 2.2.1.22, 2.2.5.1.1, 2.2.3.1), the server-originated
//! dynamic channel PDUs of `dvc_server` (MS-RDPEDYC 2.2), the server commands of `egfx_server`
//! (MS-RDPEGFX 2.2.2) and the update layouts of `update_server` (MS-RDPBCGR 2.2.9.1).
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`),
//! not from the code or the module tests. Every expectation is a hand-typed octet string or
//! constant, with values different from the specification's dumps and from `tests/server_session.rs`,
//! `tests/dvc_server.rs`, `tests/egfx_server.rs` and `tests/update_server.rs`. Where a decoder
//! exists the octets are decoded through the public API, the fields asserted and re-encoded; where
//! none exists (the server sends it, nothing in this crate receives it) the server module's output
//! is compared with the hand-typed octets. The inputs the server consumes are built with the
//! crate's client encoders: only what the server sends is under test.

#![allow(clippy::too_many_lines, clippy::type_complexity)]

use rdpkit::caps::{CapabilitySet, Pointer, Share};
use rdpkit::gcc::{
    ChannelDef, ClientBlock, ClientCoreData, ClientCoreOptional, ClientNetworkData,
    ClientSecurityData, ConferenceCreateRequest, ConferenceCreateResponse, ServerBlock,
};
use rdpkit::info::{Password, SEC_INFO_PKT, SecurityHeader};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, DomainParameters, McsResult};
use rdpkit::server_session::{
    self, SSL_REQUIRED_BY_SERVER, ServerConfig, ServerEvent, ServerSession, ServerState,
};
use rdpkit::session::{McsPdu, client_info};
use rdpkit::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries,
    STREAM_LOW, SharePdu, Synchronize,
};
use rdpkit::x224::{ConnectionConfirm, ConnectionRequest, NegData, NegReq};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

// =============================================================================================
// The connection sequence from the server side, octet by octet
// =============================================================================================

/// First MCS channel id 1100 (0x044C): I/O channel 1100, static channels 1101 and 1102, message
/// channel 1103, user channel 1104 (0x0450). The server channel is 1002 (0x03EA).
const USER: u16 = 0x0450;
const SHARE_ID: u32 = 0x0A0B_03EA;

fn config() -> ServerConfig {
    ServerConfig {
        version: 0x0008_0005,
        first_channel_id: 1100,
        multitransport: Some(0x0000_0105),
        capabilities: vec![
            CapabilitySet::Share(Share { node_id: 0x03EA }),
            CapabilitySet::Pointer(Pointer {
                color_pointer_flag: 1,
                color_pointer_cache_size: 25,
                pointer_cache_size: Some(48),
            }),
        ],
        source_descriptor: b"HS7\0".to_vec(),
        share_id: SHARE_ID,
        session_id: 9,
        ..ServerConfig::default()
    }
}

fn channel(name: &[u8]) -> ChannelDef {
    let mut n = [0u8; 8];
    n[..name.len()].copy_from_slice(name);
    ChannelDef {
        name: n,
        options: 0xC0A0_0000,
    }
}

fn connect_initial() -> Vec<u8> {
    let core = ClientCoreData {
        version: 0x0008_0004,
        desktop_width: 1280,
        desktop_height: 720,
        color_depth: 0xCA01,
        sas_sequence: 0xAA03,
        keyboard_layout: 0x0000_0409,
        client_build: 7601,
        client_name: [0; 32],
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: [0; 64],
        optional: ClientCoreOptional {
            post_beta2_color_depth: Some(0xCA01),
            client_product_id: Some(1),
            serial_number: Some(0),
            high_color_depth: Some(24),
            supported_color_depths: Some(0x0007),
            early_capability_flags: Some(0),
            client_dig_product_id: Some([0; 64]),
            connection_type: Some(0),
            pad1octet: Some(0),
            server_selected_protocol: Some(1),
            ..ClientCoreOptional::default()
        },
    };
    let request = ConferenceCreateRequest {
        blocks: vec![
            ClientBlock::Core(core),
            ClientBlock::Security(ClientSecurityData {
                encryption_methods: 0,
                ext_encryption_methods: 0,
            }),
            ClientBlock::Network(ClientNetworkData {
                channels: vec![channel(b"drdynvc"), channel(b"cliprdr")],
            }),
            ClientBlock::MessageChannel,
            ClientBlock::Multitransport(0x0000_0301),
        ],
    };
    let params = |ch, us, tok, size| DomainParameters {
        max_channel_ids: ch,
        max_user_ids: us,
        max_token_ids: tok,
        num_priorities: 1,
        min_throughput: 0,
        max_height: 1,
        max_mcs_pdu_size: size,
        protocol_version: 2,
    };
    ConnectInitial {
        calling_domain_selector: vec![1],
        called_domain_selector: vec![1],
        upward_flag: true,
        target_parameters: params(34, 2, 0, 65535),
        minimum_parameters: params(1, 1, 1, 1056),
        maximum_parameters: params(65535, 64535, 65535, 65535),
        user_data: request.encode().unwrap(),
    }
    .encode()
    .unwrap()
}

fn connection_request(requested: Option<u32>) -> Vec<u8> {
    ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=zed\r\n".to_vec(),
        neg_req: requested.map(|r| NegReq {
            flags: 0,
            requested_protocols: r,
        }),
        correlation_id: None,
    }
    .encode()
    .unwrap()
}

fn out(s: &mut ServerSession) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(p) = s.poll_transmit() {
        v.push(p);
    }
    v
}

fn send_data(channel_id: u16, user_data: Vec<u8>) -> Vec<u8> {
    McsPdu::SendData {
        indication: false,
        initiator: USER,
        channel_id,
        data_priority: 1,
        segmentation: 3,
        user_data,
    }
    .to_packet()
    .unwrap()
}

fn data_pdu(body: DataBody) -> Vec<u8> {
    DataPdu {
        pdu_source: USER,
        share_id: SHARE_ID,
        pad1: 0,
        stream_id: STREAM_LOW,
        uncompressed_length: None,
        body,
    }
    .encode()
    .unwrap()
}

/// Everything the server sends from the Connection Request to the Font Map, one entry per call.
struct Run {
    confirm: Vec<u8>,
    response: Vec<u8>,
    attach_confirm: Vec<u8>,
    join_confirms: Vec<Vec<u8>>,
    license: Vec<u8>,
    demand_active: Vec<u8>,
    synchronize: Vec<u8>,
    cooperate: Vec<u8>,
    granted: Vec<u8>,
    font_map: Vec<u8>,
}

fn run() -> Run {
    let mut s = ServerSession::new(config()).unwrap();
    s.feed(&connection_request(Some(1))).unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 1);
    let confirm = o.remove(0);
    assert_eq!(s.state(), ServerState::AwaitSecurityUpgrade);
    s.security_upgrade_done().unwrap();
    s.feed(&connect_initial()).unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 1);
    let response = o.remove(0);
    s.feed(&hex("03 00 00 0c 02 f0 80 04 01 00 01 00")).unwrap();
    s.feed(&hex("03 00 00 08 02 f0 80 28")).unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 1);
    let attach_confirm = o.remove(0);
    let mut join_confirms = Vec::new();
    for chan in [USER, 1100, 1101, 1102, 1103] {
        let mut req = hex("03 00 00 0c 02 f0 80 38 00 67");
        req.extend(chan.to_be_bytes());
        s.feed(&req).unwrap();
        let mut o = out(&mut s);
        assert_eq!(o.len(), 1);
        join_confirms.push(o.remove(0));
    }
    // Client Info PDU: the Basic security header with SEC_INFO_PKT, then the Info Packet.
    let mut info = Vec::new();
    SecurityHeader::basic(SEC_INFO_PKT).encode_into(&mut info);
    info.extend(
        client_info("DOM", "zed", Password::new("pw"))
            .encode()
            .unwrap(),
    );
    s.feed(&send_data(1100, info)).unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 2, "License Error (Valid Client) and Demand Active");
    let demand_active = o.remove(1);
    let license = o.remove(0);
    // Confirm Active, then the client's finalization.
    let confirm_active = ConfirmActive {
        pdu_source: USER,
        share_id: SHARE_ID,
        originator_id: 0x03EA,
        source_descriptor: b"MSTSC\0".to_vec(),
        capabilities: config().capabilities,
    }
    .encode()
    .unwrap();
    s.feed(&send_data(1100, confirm_active)).unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 2, "Synchronize and Control (Cooperate)");
    let cooperate = o.remove(1);
    let synchronize = o.remove(0);
    s.feed(&send_data(
        1100,
        data_pdu(DataBody::Synchronize(Synchronize {
            target_user: 0x03EA,
        })),
    ))
    .unwrap();
    s.feed(&send_data(
        1100,
        data_pdu(DataBody::Control(Control {
            action: ControlAction::Cooperate,
            grant_id: 0,
            control_id: 0,
        })),
    ))
    .unwrap();
    s.feed(&send_data(
        1100,
        data_pdu(DataBody::Control(Control {
            action: ControlAction::RequestControl,
            grant_id: 0,
            control_id: 0,
        })),
    ))
    .unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 1, "Control (Granted Control)");
    let granted = o.remove(0);
    s.feed(&send_data(
        1100,
        data_pdu(DataBody::FontList(FontEntries::FONT_LIST_DEFAULT)),
    ))
    .unwrap();
    let mut o = out(&mut s);
    assert_eq!(o.len(), 1, "Font Map");
    let font_map = o.remove(0);
    assert_eq!(s.state(), ServerState::Active);
    Run {
        confirm,
        response,
        attach_confirm,
        join_confirms,
        license,
        demand_active,
        synchronize,
        cooperate,
        granted,
        font_map,
    }
}

#[test]
fn connection_confirm_with_negotiation_response_2_2_1_2_and_2_2_1_2_1() {
    // TPKT (length 19), X.224 CC: LI 14, 0xD0, DST-REF 0, SRC-REF 0x1234, class 0; then
    // RDP_NEG_RSP: type 2, flags 0x01 (EXTENDED_CLIENT_DATA_SUPPORTED), length 8, selectedProtocol 1.
    let r = run();
    assert_eq!(
        r.confirm,
        hex("03 00 00 13 0e d0 00 00 12 34 00 02 01 08 00 01 00 00 00")
    );
    let cc = ConnectionConfirm::decode(&r.confirm).unwrap();
    assert_eq!((cc.dst_ref, cc.src_ref), (0, 0x1234));
    assert_eq!(cc.encode().unwrap(), r.confirm);
}

#[test]
fn connection_confirm_for_standard_rdp_security_has_selected_protocol_zero() {
    let mut s = ServerSession::new(ServerConfig {
        enhanced_protocols: 0,
        neg_flags: 0,
        ..ServerConfig::default()
    })
    .unwrap();
    s.feed(&connection_request(Some(3))).unwrap();
    // flags 0, selectedProtocol PROTOCOL_RDP.
    assert_eq!(
        out(&mut s),
        vec![hex(
            "03 00 00 13 0e d0 00 00 12 34 00 02 00 08 00 00 00 00 00"
        )]
    );
    assert_eq!(s.state(), ServerState::AwaitConnectInitial);
}

#[test]
fn connection_confirm_without_a_negotiation_request_has_no_negotiation_structure() {
    let mut s = ServerSession::new(ServerConfig::default()).unwrap();
    s.feed(&connection_request(None)).unwrap();
    // 2.2.1.2: rdpNegData is optional; LI is 6, the packet 11 octets.
    assert_eq!(out(&mut s), vec![hex("03 00 00 0b 06 d0 00 00 12 34 00")]);
}

#[test]
fn connection_confirm_with_negotiation_failure_2_2_1_2_2() {
    // RDP_NEG_FAILURE: type 3, flags 0, length 8, failureCode 1 (SSL_REQUIRED_BY_SERVER).
    let mut s = ServerSession::new(ServerConfig {
        allow_standard_rdp: false,
        ..ServerConfig::default()
    })
    .unwrap();
    s.feed(&connection_request(Some(0))).unwrap();
    assert_eq!(
        out(&mut s),
        vec![hex(
            "03 00 00 13 0e d0 00 00 12 34 00 03 00 08 00 01 00 00 00"
        )]
    );
    assert_eq!(s.state(), ServerState::Disconnected);
    assert_eq!(SSL_REQUIRED_BY_SERVER, 1);
    assert_eq!(server_session::SSL_NOT_ALLOWED_BY_SERVER, 2);
    assert_eq!(server_session::HYBRID_REQUIRED_BY_SERVER, 5);
    assert_eq!(server_session::ENTRA_AUTH_REQUIRED_BY_SERVER, 7);
    let cc = ConnectionConfirm::decode(&hex(
        "03 00 00 13 0e d0 00 00 12 34 00 03 00 08 00 05 00 00 00",
    ))
    .unwrap();
    assert_eq!(
        cc.neg_data().unwrap(),
        Some(NegData::Failure { failure_code: 5 })
    );
}

#[test]
fn connect_response_carries_the_server_blocks_2_2_1_4() {
    let r = run();
    let resp = ConnectResponse::decode(&r.response).unwrap();
    assert_eq!(resp.result, McsResult::Successful);
    assert_eq!(resp.called_connect_id, 0);
    // The prefix of the BER Connect-Response: TPKT, Data TPDU, [APPLICATION 102] (7f 66).
    assert_eq!(&r.response[4..9], hex("02 f0 80 7f 66"));
    // The blocks as hand-typed: Server Core (version 0x00080005, clientRequestedProtocols 1),
    // Server Security (no encryption: method 0, level 0, nothing after them), Server Network
    // (I/O channel 1100, two channels 1101 and 1102, no pad for an even count), Server Message
    // Channel (1103) and Server Multitransport (flags 0x105).
    let blocks = hex("01 0c 0c 00 05 00 08 00 01 00 00 00 \
         02 0c 0c 00 00 00 00 00 00 00 00 00 \
         03 0c 0c 00 4c 04 02 00 4d 04 4e 04 \
         04 0c 06 00 4f 04 \
         08 0c 08 00 05 01 00 00");
    let mark = r
        .response
        .windows(4)
        .position(|w| w == b"McDn")
        .expect("the GCC Conference Create Response key");
    let tail = &resp.user_data;
    let at = tail.windows(4).position(|w| w == b"McDn").unwrap();
    assert!(mark > 0);
    // After the key: a one-octet PER length of the blocks, then the blocks.
    assert_eq!(tail[at + 4], u8::try_from(blocks.len()).unwrap());
    assert_eq!(tail[at + 5..], blocks[..]);
    // And decoded through the API.
    let gcc = ConferenceCreateResponse::decode(&resp.user_data).unwrap();
    let mut seen = 0;
    for b in &gcc.blocks {
        match b {
            ServerBlock::Core(c) => {
                seen += 1;
                assert_eq!(c.version, 0x0008_0005);
                assert_eq!(c.client_requested_protocols, Some(1));
            }
            ServerBlock::Security(s) => {
                seen += 1;
                assert_eq!((s.encryption_method, s.encryption_level), (0, 0));
                assert!(s.server_random.is_empty() && s.server_certificate.is_empty());
            }
            ServerBlock::Network(n) => {
                seen += 1;
                assert_eq!(n.mcs_channel_id, 1100);
                assert_eq!(n.channel_ids, [1101, 1102]);
            }
            ServerBlock::Multitransport(f) => {
                seen += 1;
                assert_eq!(*f, 0x0105);
            }
            ServerBlock::Unknown(u) => {
                seen += 1;
                assert_eq!(u.block_type, 0x0C04);
                assert_eq!(u.data, [0x4F, 0x04]);
            }
        }
    }
    assert_eq!(seen, 5);
    assert_eq!(gcc.encode().unwrap(), resp.user_data);
}

#[test]
fn attach_user_confirm_and_channel_join_confirms_2_2_1_7_and_2_2_1_9() {
    let r = run();
    // choice 11 with the initiator option bit (0x2e), result 0 (rt-successful), initiator 1104
    // as a UserId (1104 - 1001 = 103 = 0x0067).
    assert_eq!(r.attach_confirm, hex("03 00 00 0b 02 f0 80 2e 00 00 67"));
    // choice 15 with the channelId option bit (0x3e), result 0, initiator, requested, channelId:
    // the initiator is a UserId (offset 1001), the other two raw 16-bit integers.
    let expect = [
        "03 00 00 0f 02 f0 80 3e 00 00 67 04 50 04 50",
        "03 00 00 0f 02 f0 80 3e 00 00 67 04 4c 04 4c",
        "03 00 00 0f 02 f0 80 3e 00 00 67 04 4d 04 4d",
        "03 00 00 0f 02 f0 80 3e 00 00 67 04 4e 04 4e",
        "03 00 00 0f 02 f0 80 3e 00 00 67 04 4f 04 4f",
    ];
    for (got, want) in r.join_confirms.iter().zip(expect) {
        assert_eq!(*got, hex(want));
        match McsPdu::decode(&got[7..]).unwrap() {
            McsPdu::ChannelJoinConfirm {
                result,
                initiator,
                requested,
                channel_id,
            } => {
                assert_eq!(result, McsResult::Successful);
                assert_eq!(initiator, USER);
                assert_eq!(channel_id, Some(requested));
            }
            other => panic!("not a join confirm: {other:?}"),
        }
    }
}

#[test]
fn license_error_valid_client_as_the_server_sends_it_2_2_1_12() {
    let r = run();
    // SendDataIndication: 0x68, initiator 1002 as UserId (0x0001), channelId 1100, 0x70 (priority
    // high, begin | end), length 20; userData: Basic security header with SEC_LICENSE_PKT
    // (flags 0x0080, flagsHi 0), LICENSE_PREAMBLE ERROR_ALERT, version 3, size 16, then
    // STATUS_VALID_CLIENT, ST_NO_TRANSITION and an empty BB_ERROR_BLOB.
    assert_eq!(
        r.license,
        hex("03 00 00 22 02 f0 80 68 00 01 04 4c 70 14 \
             80 00 00 00 ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00")
    );
}

#[test]
fn demand_active_layout_2_2_1_13_1_1() {
    let r = run();
    // Share Control Header: totalLength 44, pduType 0x0011 (DEMANDACTIVEPDU | version 1 << 4),
    // pduSource 0x03EA; shareID; lengthSourceDescriptor 4; lengthCombinedCapabilities 22 (counts
    // numberCapabilities, pad2Octets and the sets); sourceDescriptor "HS7\0"; numberCapabilities 2;
    // pad2Octets; the Share set (type 9, length 8, nodeID 0x03EA, pad); the Pointer set (type 8,
    // length 10: flag 1, 25 colour entries, 48 pointer entries); sessionId 9.
    let share_pdu = hex(
        "2c 00 11 00 ea 03 ea 03 0b 0a 04 00 16 00 48 53 37 00 02 00 00 00 \
         09 00 08 00 ea 03 00 00 \
         08 00 0a 00 01 00 19 00 30 00 \
         09 00 00 00",
    );
    let mut want = hex("03 00 00 3a 02 f0 80 68 00 01 04 4c 70 2c");
    want.extend(&share_pdu);
    assert_eq!(r.demand_active, want);
    let SharePdu::DemandActive(d) = SharePdu::decode(&share_pdu).unwrap() else {
        panic!("not a demand active");
    };
    assert_eq!(d.pdu_source, 0x03EA);
    assert_eq!(d.share_id, 0x0A0B_03EA);
    assert_eq!(d.source_descriptor, b"HS7\0");
    assert_eq!(d.session_id, 9);
    assert_eq!(d.capabilities, config().capabilities);
    assert_eq!(d.encode().unwrap(), share_pdu);
    let again = DemandActive {
        pdu_source: 0x03EA,
        share_id: 0x0A0B_03EA,
        source_descriptor: b"HS7\0".to_vec(),
        capabilities: d.capabilities.clone(),
        session_id: 9,
    };
    assert_eq!(again.encode().unwrap(), share_pdu);
}

/// The Data PDU the server sent, with the `uncompressedLength` word (octets 12 and 13 of the
/// share PDU) cleared: that word is the subject of its own test below.
fn share_part(sdin: &[u8], head: usize) -> Vec<u8> {
    let mut v = sdin[head..].to_vec();
    v[12] = 0;
    v[13] = 0;
    v
}

#[test]
fn server_finalization_pdus_2_2_1_19_to_2_2_1_22() {
    let r = run();
    // Send Data Indication on the I/O channel 1100, 0x70, then the share PDU (no security header:
    // no encryption). Share Control Header: totalLength, 0x0017 (DATAPDU | version 1 << 4),
    // pduSource 0x03EA; Share Data Header: shareID, pad1 0, streamID, uncompressedLength
    // (cleared here), pduType2, compressedType 0, compressedLength 0.
    let head = 14;
    assert_eq!(
        r.synchronize[..head],
        hex("03 00 00 24 02 f0 80 68 00 01 04 4c 70 16")
    );
    // Synchronize: pduType2 0x1F, messageType SYNCMSGTYPE_SYNC (1), targetUser 0 (3.3.5.3.19).
    assert_eq!(
        share_part(&r.synchronize, head),
        hex("16 00 17 00 ea 03 ea 03 0b 0a 00 01 00 00 1f 00 00 00 01 00 00 00")
    );
    // Control (Cooperate): pduType2 0x14, action 4, grantId 0, controlId 0.
    assert_eq!(
        r.cooperate[..head],
        hex("03 00 00 28 02 f0 80 68 00 01 04 4c 70 1a")
    );
    assert_eq!(
        share_part(&r.cooperate, head),
        hex("1a 00 17 00 ea 03 ea 03 0b 0a 00 01 00 00 14 00 00 00 04 00 00 00 00 00 00 00")
    );
    // Control (Granted Control): action 2, grantId = user channel 1104 (0x0450), controlId =
    // server channel 0x03EA (4 octets).
    assert_eq!(
        share_part(&r.granted, head),
        hex("1a 00 17 00 ea 03 ea 03 0b 0a 00 01 00 00 14 00 00 00 02 00 50 04 ea 03 00 00")
    );
    // Font Map: pduType2 0x28, numberEntries 0, totalNumEntries 0, mapFlags 3, entrySize 4.
    assert_eq!(
        share_part(&r.font_map, head),
        hex("1a 00 17 00 ea 03 ea 03 0b 0a 00 01 00 00 28 00 00 00 00 00 00 00 03 00 04 00")
    );
    // The same octets decode to the typed bodies.
    let sync = SharePdu::decode(&r.synchronize[head..]).unwrap();
    let SharePdu::Data(d) = sync else {
        panic!("not data");
    };
    assert_eq!(d.share_id, SHARE_ID);
    assert_eq!(
        d.body,
        DataBody::Synchronize(Synchronize { target_user: 0 })
    );
    let SharePdu::Data(d) = SharePdu::decode(&r.font_map[head..]).unwrap() else {
        panic!("not data");
    };
    assert_eq!(d.body, DataBody::FontMap(FontEntries::FONT_MAP_DEFAULT));
}

#[test]
#[ignore = "not implemented: discrepancy: the server writes uncompressedLength as the body plus four (8 for Synchronize, 12 for Control and Font Map) where the server dumps MS-RDPBCGR 4.1.19 to 4.1.22 give the whole PDU length (22, 26, 26)"]
fn server_finalization_uncompressed_length_is_the_whole_pdu_length_in_the_server_dumps() {
    // MS-RDPBCGR 2.2.8.1.1.1.2: "The uncompressed length of the packet in bytes". The four server
    // dumps (4.1.19 Synchronize, 4.1.20 and 4.1.21 Control, 4.1.22 Font Map) all carry the
    // totalLength of the Share Control Header (0x16, 0x1A, 0x1A, 0x1A). Clients ignore the field.
    let r = run();
    let head = 14;
    for (pdu, len) in [
        (&r.synchronize, 22u16),
        (&r.cooperate, 26),
        (&r.granted, 26),
        (&r.font_map, 26),
    ] {
        let got = u16::from_le_bytes([pdu[head + 12], pdu[head + 13]]);
        assert_eq!(got, len);
    }
    // The slow-path update builder writes the same field the same way (a Set Error Info PDU is 22
    // octets: totalLength 22).
    let pdu = SlowPath::new(SHARE_ID)
        .update(&ServerUpdate::SetErrorInfo(rdpkit::update::ErrorInfo(0x0C)))
        .unwrap();
    assert_eq!(u16::from_le_bytes([pdu[12], pdu[13]]), 22);
}

#[test]
fn events_report_the_sequence_in_order() {
    let mut s = ServerSession::new(config()).unwrap();
    s.feed(&connection_request(Some(1))).unwrap();
    s.security_upgrade_done().unwrap();
    s.feed(&connect_initial()).unwrap();
    let mut tags = Vec::new();
    while let Some(e) = s.poll_event() {
        tags.push(match e {
            ServerEvent::ConnectionRequested { .. } => "cr",
            ServerEvent::ProtocolSelected { .. } => "sel",
            ServerEvent::BasicSettingsExchanged { .. } => "basic",
            _ => "other",
        });
    }
    assert_eq!(tags, ["cr", "sel", "basic"]);
}

// =============================================================================================
// Server updates: update_server, display, orders (MS-RDPBCGR 2.2.9, MS-RDPEGDI 2.2.2.1, 2.2.2.2)
// =============================================================================================

use rdpkit::fastpath::UpdateCode;
use rdpkit::orders::{frame_fast_path_update, frame_slow_path_update};
use rdpkit::share::ShareControlHeader;
use rdpkit::update::{ExBitmapHeader, FrameAction, Point, PointerUpdate, SurfaceCommand};
use rdpkit::update_server::{
    BitmapCoding, FastPathBuilder, ServerUpdate, SlowPath, bitmap_rect, color_pointer_from_bgra,
    ex_bitmap, framed_surface_commands, new_pointer_from_bgra, set_surface_bits,
    stream_surface_bits,
};

#[test]
fn bitmap_rectangle_and_update_layout_2_2_9_1_1_3_1_2() {
    // A 3 by 2 image at 24 bits per pixel placed at (10, 20), top-down input:
    //   row 0: (1,2,3) (4,5,6) (7,8,9)   row 1: (11,12,13) (14,15,16) (17,18,19)
    // TS_BITMAP_DATA: destLeft 10, destTop 20, destRight 12 and destBottom 21 (inclusive), width 3,
    // height 2, bitsPerPixel 24, flags 0, bitmapLength 24; the data is bottom-up with every row
    // padded to a multiple of four octets (9 octets -> 12).
    let pixels = hex("01 02 03 04 05 06 07 08 09 0b 0c 0d 0e 0f 10 11 12 13");
    let r = bitmap_rect(&pixels, 3, 2, 24, 10, 20, BitmapCoding::Uncompressed).unwrap();
    assert_eq!(
        (r.dest_left, r.dest_top, r.dest_right, r.dest_bottom),
        (10, 20, 12, 21)
    );
    assert_eq!(
        (r.width, r.height, r.bits_per_pixel, r.flags),
        (3, 2, 24, 0)
    );
    assert_eq!(
        r.data,
        hex("0b 0c 0d 0e 0f 10 11 12 13 00 00 00 01 02 03 04 05 06 07 08 09 00 00 00")
    );
    // The Bitmap Update body: updateType UPDATETYPE_BITMAP (1), numberRectangles 1, the rectangle.
    let body = hex(
        "01 00 01 00 0a 00 14 00 0c 00 15 00 03 00 02 00 18 00 00 00 18 00 \
         0b 0c 0d 0e 0f 10 11 12 13 00 00 00 01 02 03 04 05 06 07 08 09 00 00 00",
    );
    assert_eq!(
        ServerUpdate::bitmap(&[r.as_rect()]).unwrap(),
        ServerUpdate::Bitmap(body.clone())
    );
    // Slow path: Share Data PDU type 2 (PDUTYPE2_UPDATE) around it; fast path: code 1.
    assert_eq!(
        ServerUpdate::Bitmap(body.clone()).slow_path().unwrap(),
        (0x02, body.clone())
    );
    assert_eq!(
        ServerUpdate::Bitmap(body.clone()).fast_path().unwrap(),
        (UpdateCode::Bitmap, body)
    );
    // 16 bits per pixel, one pixel wide: the 2-octet row pads to 4.
    let r = bitmap_rect(
        &hex("a1 a2 b1 b2"),
        1,
        2,
        16,
        0,
        0,
        BitmapCoding::Uncompressed,
    )
    .unwrap();
    assert_eq!(r.data, hex("b1 b2 00 00 a1 a2 00 00"));
    assert_eq!((r.dest_right, r.dest_bottom), (0, 1));
}

#[test]
fn compressed_bitmap_header_layout_2_2_9_1_1_3_1_2_3() {
    // BITMAP_COMPRESSION (0x0001) with the TS_CD_HEADER: cbCompFirstRowSize 0, cbCompMainBodySize,
    // cbScanWidth (the width in pixels, divisible by 4) and cbUncompressedSize (4 * 1 * 2 = 8).
    let pixels = hex("01 02 03 04 05 06 07 08");
    let r = bitmap_rect(
        &pixels,
        4,
        2,
        8,
        0,
        0,
        BitmapCoding::Rle {
            compression_header: true,
        },
    )
    .unwrap();
    assert_eq!(r.flags, 0x0001);
    assert_eq!(r.width, 4);
    let main = u16::try_from(r.data.len() - 8).unwrap().to_le_bytes();
    assert_eq!(r.data[..8], [0, 0, main[0], main[1], 4, 0, 8, 0]);
    // NO_BITMAP_COMPRESSION_HDR (0x0400) drops the eight octets of the header.
    let r = bitmap_rect(
        &pixels,
        4,
        2,
        8,
        0,
        0,
        BitmapCoding::Rle {
            compression_header: false,
        },
    )
    .unwrap();
    assert_eq!(r.flags, 0x0401);
    assert_ne!(r.data.len(), 0);
}

#[test]
fn palette_update_layout_2_2_9_1_1_3_1_1_1() {
    // updateType UPDATETYPE_PALETTE (2), pad2Octets, numberColors 256, then 256 RGB triplets.
    let mut entries = [[0u8; 3]; 256];
    for (i, e) in entries.iter_mut().enumerate() {
        let i = u8::try_from(i).unwrap();
        *e = [i, 255 - i, i ^ 0x5A];
    }
    let (t, body) = ServerUpdate::palette(&entries).slow_path().unwrap();
    assert_eq!(t, 0x02);
    assert_eq!(body[..8], hex("02 00 00 00 00 01 00 00"));
    assert_eq!(body.len(), 8 + 768);
    assert_eq!(body[8..14], hex("00 ff 5a 01 fe 5b"));
    let (code, fast) = ServerUpdate::palette(&entries).fast_path().unwrap();
    assert_eq!(code, UpdateCode::Palette);
    assert_eq!(fast, body);
}

#[test]
fn orders_update_framing_2_2_2_1_and_2_2_2_2_of_ms_rdpegdi() {
    let orders = hex("ee 11 22 33 44");
    // TS_UPDATE_ORDERS_PDU_DATA: updateType 0, pad2OctetsA, numberOrders, pad2OctetsB, orderData.
    assert_eq!(
        frame_slow_path_update(3, &orders),
        hex("00 00 00 00 03 00 00 00 ee 11 22 33 44")
    );
    // TS_FP_UPDATE_ORDERS body: numberOrders, orderData.
    assert_eq!(
        frame_fast_path_update(3, &orders),
        hex("03 00 ee 11 22 33 44")
    );
    let u = ServerUpdate::Orders {
        number: 3,
        data: orders.clone(),
    };
    assert_eq!(
        u.slow_path().unwrap(),
        (0x02, hex("00 00 00 00 03 00 00 00 ee 11 22 33 44"))
    );
    assert_eq!(
        u.fast_path().unwrap(),
        (UpdateCode::Orders, hex("03 00 ee 11 22 33 44"))
    );
}

#[test]
fn slow_path_set_error_info_pdu_2_2_5_1_1() {
    // Share Control Header: totalLength 22, pduType 0x0017, pduSource 0x03EA; Share Data Header:
    // shareID, pad1, streamID, uncompressedLength (masked: see the ignored discrepancy test),
    // pduType2 0x2F (PDUTYPE2_SET_ERROR_INFO_PDU), compressedType 0, compressedLength 0; then the
    // 32-bit errorInfo.
    let sp = SlowPath::new(0x0102_03EA);
    let pdu = sp
        .update(&ServerUpdate::SetErrorInfo(rdpkit::update::ErrorInfo(
            0x0000_000C,
        )))
        .unwrap();
    let mut masked = pdu.clone();
    masked[12] = 0;
    masked[13] = 0;
    assert_eq!(
        masked,
        hex("16 00 17 00 ea 03 ea 03 02 01 00 01 00 00 2f 00 00 00 0c 00 00 00")
    );
    let SharePdu::Data(d) = SharePdu::decode(&pdu).unwrap() else {
        panic!("not data");
    };
    assert_eq!(d.share_id, 0x0102_03EA);
    assert_eq!(d.pdu_source, 0x03EA);
}

#[test]
fn deactivate_all_header_layout_2_2_3_1() {
    // TS_DEACTIVATE_ALL_PDU: Share Control Header with pduType 0x0016 (DEACTIVATEALLPDU 6 | version
    // 1 << 4), then shareID, lengthSourceDescriptor, sourceDescriptor (here "ab\0").
    // The crate has no type for it (`SharePdu::decode` answers Unsupported): only the header is read.
    let pdu = hex("0f 00 16 00 ea 03 ea 03 02 01 03 00 61 62 00");
    let (h, rest) = ShareControlHeader::decode(&pdu).unwrap();
    assert_eq!(h.pdu_type, 6);
    assert_eq!(h.pdu_source, 0x03EA);
    assert_eq!(rest, hex("ea 03 02 01 03 00 61 62 00"));
    assert!(SharePdu::decode(&pdu).is_err());
}

#[test]
fn fast_path_output_framing_2_2_9_1_2_and_2_2_9_1_2_1() {
    let mut b = FastPathBuilder::new(1024).unwrap();
    // One update: fpOutputHeader 0x00, length1 = the whole PDU (9), updateHeader (code 8 position,
    // single, uncompressed) 0x08, size 4, the data.
    let pdus = b
        .build(&[(UpdateCode::PointerPosition, &hex("34 12 78 56"))])
        .unwrap();
    assert_eq!(pdus, vec![hex("00 09 08 04 00 34 12 78 56")]);
    // Two small updates share one PDU: Synchronize (code 3) and Pointer Hidden (code 5), empty data.
    let pdus = b
        .build(&[
            (UpdateCode::Synchronize, &[]),
            (UpdateCode::PointerHidden, &[]),
        ])
        .unwrap();
    assert_eq!(pdus, vec![hex("00 08 03 00 00 05 00 00")]);
    // A PDU of 128 octets or more uses the two-octet length: the high bit of length1 and 15 bits
    // big-endian. 200 octets of data: 3 + 3 + 200 = 206 = 0x00CE.
    let data: Vec<u8> = (0..200u8).collect();
    let pdus = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap();
    assert_eq!(pdus.len(), 1);
    assert_eq!(pdus[0][..6], hex("00 80 ce 01 c8 00"));
    assert_eq!(pdus[0][6..], data[..]);
    assert_eq!(pdus[0].len(), 206);
}

#[test]
fn fast_path_fragmentation_codes_2_2_9_1_2_1() {
    // A 64-octet PDU limit leaves 61 octets for updates and 58 for one update's data after its own
    // three-octet header; 130 octets of data become 58 + 58 + 14. FASTPATH_FRAGMENT_FIRST (2) is in
    // bits 4-5 of updateHeader (0x20), NEXT (3) 0x30, LAST (1) 0x10; the code is Orders (0).
    let mut b = FastPathBuilder::new(64).unwrap().with_fragmentation(4096);
    let data: Vec<u8> = (1..=130u8).collect();
    let pdus = b.build(&[(UpdateCode::Orders, &data)]).unwrap();
    assert_eq!(pdus.len(), 3);
    let mut first = hex("00 3f 20 3a 00");
    first.extend(&data[..58]);
    let mut next = hex("00 3f 30 3a 00");
    next.extend(&data[58..116]);
    let mut last = hex("00 13 10 0e 00");
    last.extend(&data[116..]);
    assert_eq!(pdus, vec![first, next, last]);
    // Without fragmentation allowed the same update is refused.
    let mut plain = FastPathBuilder::new(64).unwrap();
    assert!(plain.build(&[(UpdateCode::Orders, &data)]).is_err());
}

#[test]
fn color_pointer_masks_follow_2_2_9_1_1_4_4() {
    // 3 by 2 pointer, BGRA top-down:
    //   row 0: (10,11,12 opaque) (20,21,22 opaque) (30,31,32 alpha 0)
    //   row 1: (40,41,42 opaque) (50,51,52 alpha 0) (60,61,62 opaque)
    let bgra = hex("0a 0b 0c ff 14 15 16 ff 1e 1f 20 00 \
         28 29 2a ff 32 33 34 00 3c 3d 3e ff");
    let cp = color_pointer_from_bgra(4, Point { x: 5, y: 6 }, 3, 2, &bgra).unwrap();
    assert_eq!(cp.cache_index, 4);
    // XOR: 24 bpp, bottom-up, each 9-octet row padded to 10 (the spec's 3 by 3 example);
    // a transparent pixel has XOR zero.
    assert_eq!(
        cp.xor_mask,
        hex("28 29 2a 00 00 00 3c 3d 3e 00 0a 0b 0c 14 15 16 00 00 00 00")
    );
    // AND: 1 bpp bottom-up, each 3-bit row padded to 2 octets, the leftmost pixel in the top bit.
    assert_eq!(cp.and_mask, hex("40 00 20 00"));
    // The slow-path body: messageType TS_PTRMSGTYPE_COLOR (6), pad, cacheIndex, hotSpot (x, y),
    // width, height, lengthAndMask 4, lengthXorMask 20, xorMaskData, andMaskData.
    let body = PointerUpdate::Color(cp.clone()).encode().unwrap();
    assert_eq!(
        body[..18],
        hex("06 00 00 00 04 00 05 00 06 00 03 00 02 00 04 00 14 00")
    );
    assert_eq!(body[18..38], cp.xor_mask[..]);
    assert_eq!(body[38..], cp.and_mask[..]);
    // A New Pointer at 32 bpp keeps the alpha in the XOR pixels: 12-octet rows, AND all zero.
    let np = new_pointer_from_bgra(4, Point { x: 5, y: 6 }, 3, 2, &bgra).unwrap();
    assert_eq!(np.xor_bpp, 32);
    assert_eq!(
        np.pointer.xor_mask,
        hex("28 29 2a ff 32 33 34 00 3c 3d 3e ff 0a 0b 0c ff 14 15 16 ff 1e 1f 20 00")
    );
    assert_eq!(np.pointer.and_mask, hex("00 00 00 00"));
    let body = PointerUpdate::New(np).encode().unwrap();
    // messageType TS_PTRMSGTYPE_POINTER (8), pad, xorBpp 32, then the Color Pointer attribute.
    assert_eq!(body[..8], hex("08 00 00 00 20 00 04 00"));
}

#[test]
fn surface_commands_layouts_2_2_9_2() {
    // Set Surface Bits: cmdType 1, destLeft 7, destTop 9, destRight 23 and destBottom 17 (both
    // exclusive: left + width, top + height), then TS_BITMAP_DATA_EX: bpp 32, flags 0, reserved 0,
    // codecID 3, width 16, height 8, bitmapDataLength 4, bitmapData.
    let ex = ex_bitmap(32, 3, 16, 8, None, hex("de ad be ef"));
    let set = set_surface_bits(7, 9, ex.clone()).unwrap();
    assert_eq!(
        SurfaceCommand::encode_all(&[set]).unwrap(),
        hex("01 00 07 00 09 00 17 00 11 00 20 00 00 03 10 00 08 00 04 00 00 00 de ad be ef")
    );
    // Stream Surface Bits is cmdType 6.
    let stream = stream_surface_bits(7, 9, ex).unwrap();
    assert_eq!(
        SurfaceCommand::encode_all(&[stream]).unwrap()[..2],
        hex("06 00")
    );
    // With exBitmapDataHeader: EX_COMPRESSED_BITMAP_HEADER_PRESENT (flags 0x01) and the 24-octet
    // header (highUniqueId, lowUniqueId, tmMilliseconds, tmSeconds) before the data.
    let ex = ex_bitmap(
        24,
        1,
        2,
        2,
        Some(ExBitmapHeader {
            high_unique_id: 0x0102_0304,
            low_unique_id: 0x0A0B_0C0D,
            tm_milliseconds: 0x1122_3344_5566_7788,
            tm_seconds: 0x99,
        }),
        hex("77"),
    );
    let cmd = set_surface_bits(0, 0, ex).unwrap();
    assert_eq!(
        SurfaceCommand::encode_all(&[cmd]).unwrap(),
        hex(
            "01 00 00 00 00 00 02 00 02 00 18 01 00 01 02 00 02 00 01 00 00 00 \
             04 03 02 01 0d 0c 0b 0a 88 77 66 55 44 33 22 11 99 00 00 00 00 00 00 00 77"
        )
    );
    // Frame Marker: cmdType 4, frameAction (0 begin, 1 end), frameId.
    let cmds = framed_surface_commands(0x0000_0102, Vec::new());
    assert_eq!(
        SurfaceCommand::encode_all(&cmds).unwrap(),
        hex("04 00 00 00 02 01 00 00 04 00 01 00 02 01 00 00")
    );
    assert!(matches!(
        cmds[0],
        SurfaceCommand::FrameMarker {
            action: FrameAction::Begin,
            frame_id: 0x0102
        }
    ));
    // Fast path: updateCode 4 (FASTPATH_UPDATETYPE_SURFCMDS).
    let (code, _) = ServerUpdate::SurfaceCommands(cmds).fast_path().unwrap();
    assert_eq!(code, UpdateCode::SurfaceCommands);
}

// =============================================================================================
// dvc_server: MS-RDPEDYC 2.2, the PDUs the server manager sends
// =============================================================================================

use rdpkit::dvc::SoftSyncChannelList;
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

struct Quiet;

impl DvcServerHandler for Quiet {
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn close(&mut self, _channel_id: u32) {}
}

fn opened(version: u16, name: &[u8], pri: u8) -> (DvcServerManager, u32, Vec<u8>) {
    let mut m = DvcServerManager::new(DvcServerLimits {
        max_version: version,
        priority_charges: [0x0300, 0x0200, 0x0100, 0x0080],
        ..DvcServerLimits::default()
    });
    m.start().unwrap();
    let (id, queued) = m.create_channel(name, pri, Box::new(Quiet)).unwrap();
    assert!(
        queued.is_empty(),
        "no Create Request before the capabilities response"
    );
    let rsp = if version == 1 {
        hex("50 00 01 00")
    } else if version == 2 {
        hex("50 00 02 00")
    } else {
        hex("50 00 03 00")
    };
    let out = m.handle(&rsp).unwrap();
    assert_eq!(out.len(), 1);
    (m, id, out.into_iter().next().unwrap())
}

#[test]
fn capabilities_request_layouts_2_2_1_1() {
    // Cmd 5 in the top nibble (0x50), Pad 0, Version, then (version 2 and 3) the four
    // PriorityCharge values in order.
    let limits = |v| DvcServerLimits {
        max_version: v,
        priority_charges: [0x0300, 0x0200, 0x0100, 0x0080],
        ..DvcServerLimits::default()
    };
    assert_eq!(
        DvcServerManager::new(limits(1)).start().unwrap(),
        hex("50 00 01 00")
    );
    assert_eq!(
        DvcServerManager::new(limits(2)).start().unwrap(),
        hex("50 00 02 00 00 03 00 02 00 01 80 00")
    );
    assert_eq!(
        DvcServerManager::new(limits(3)).start().unwrap(),
        hex("50 00 03 00 00 03 00 02 00 01 80 00")
    );
}

#[test]
fn create_request_layout_2_2_2_1() {
    // Cmd 1 (0x10), cbId in bits 0-1 (0: one octet of ChannelId), Pri in bits 2-3, then
    // ChannelId and the null-terminated ANSI name. Priority is honoured from version 2 on.
    let (_, id, req) = opened(2, b"echo", 2);
    assert_eq!(id, 1);
    assert_eq!(req, hex("18 01 65 63 68 6f 00"));
    let (_, _, req) = opened(1, b"echo", 2);
    assert_eq!(req, hex("10 01 65 63 68 6f 00"));
    let (_, _, req) = opened(3, b"x", 3);
    assert_eq!(req, hex("1c 01 78 00"));
}

#[test]
fn create_request_uses_a_two_octet_channel_id_from_256() {
    let mut m = DvcServerManager::new(DvcServerLimits {
        max_version: 3,
        max_channels: 400,
        ..DvcServerLimits::default()
    });
    m.start().unwrap();
    m.handle(&hex("50 00 03 00")).unwrap();
    let mut last = Vec::new();
    let mut id = 0;
    for _ in 0..256 {
        let (i, out) = m.create_channel(b"x", 1, Box::new(Quiet)).unwrap();
        id = i;
        last = out.into_iter().next().unwrap();
    }
    assert_eq!(id, 256);
    // cbId 1: the ChannelId is two octets (0x0100 little-endian); Pri 1 is 0x04.
    assert_eq!(last, hex("15 00 01 78 00"));
    // The Create Response (cmd 1, ChannelId, CreationStatus 0) opens it; a Data PDU on it names it
    // with the same two-octet form: Cmd 3 (0x30) | cbId 1.
    m.handle(&hex("11 00 01 00 00 00 00")).unwrap();
    assert_eq!(
        m.send(256, &hex("aa bb")).unwrap(),
        vec![hex("31 00 01 aa bb")]
    );
}

#[test]
fn data_data_first_and_close_layouts_2_2_3_1_2_2_3_2_and_2_2_4() {
    let (mut m, id, _) = opened(2, b"echo", 0);
    m.handle(&hex("10 01 00 00 00 00")).unwrap();
    // DYNVC_DATA: Cmd 3, one-octet ChannelId, the data.
    assert_eq!(
        m.send(id, &hex("01 02 03")).unwrap(),
        vec![hex("30 01 01 02 03")]
    );
    // DYNVC_DATA_FIRST for a 3195-octet message (the length of the specification's 4.3.1 example):
    // Cmd 2, Len 1 (two-octet Length) in bits 2-3, cbId 0 -> 0x24; ChannelId; Length 0x0C7B; the
    // first (1600 - 4) = 1596 octets. Then DYNVC_DATA PDUs of (1600 - 2) = 1598 octets.
    let msg: Vec<u8> = (0..3195u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let out = m.send(id, &msg).unwrap();
    assert_eq!(out.len(), 3);
    assert_eq!(out[0][..4], hex("24 01 7b 0c"));
    assert_eq!(out[0][4..], msg[..1596]);
    assert_eq!(out[1][..2], hex("30 01"));
    assert_eq!(out[1][2..], msg[1596..1596 + 1598]);
    assert_eq!(out[2][..2], hex("30 01"));
    assert_eq!(out[2][2..], msg[1596 + 1598..]);
    assert_eq!(out[0].len(), 1600);
    assert_eq!(out[1].len(), 1600);
    // DYNVC_CLOSE: Cmd 4 (0x40), ChannelId.
    assert_eq!(m.close(id).unwrap(), hex("40 01"));
}

#[test]
fn soft_sync_request_layout_2_2_5_1() {
    let (mut m, id, _) = opened(3, b"echo", 0);
    m.handle(&hex("10 01 00 00 00 00")).unwrap();
    m.tunnel_ready(1).unwrap();
    // Cmd 8 (0x80), Pad, Length (the Length, Flags, NumberOfTunnels and list octets: 4 + 2 + 2 +
    // (4 + 2 + 4) = 18), Flags SOFT_SYNC_TCP_FLUSHED | SOFT_SYNC_CHANNEL_LIST_PRESENT (3),
    // NumberOfTunnels 1, then one channel list: TunnelType 1 (UDPFECR), NumberOfDVCs 1, DVC id 1.
    let req = m
        .soft_sync_request(vec![SoftSyncChannelList {
            tunnel_type: 1,
            dvc_ids: vec![id],
        }])
        .unwrap();
    assert_eq!(
        req,
        hex("80 00 12 00 00 00 03 00 01 00 01 00 00 00 01 00 01 00 00 00")
    );
}

// =============================================================================================
// egfx_server: MS-RDPEGFX 2.2.2, the commands the server sends (each wrapped in RDP_SEGMENTED_DATA,
// 2.2.5: SINGLE 0xE0, then RDP8_BULK_ENCODED_DATA with type 4 uncompressed: 0x04)
// =============================================================================================

use rdpkit::egfx::{CodecId, Color32, FrameTime, MonitorDef, PixelFormat, Point16, Rect16};
use rdpkit::egfx_server::{EgfxServer, ServerConfig as EgfxConfig};

fn rect16(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

fn one(s: &mut EgfxServer) -> Vec<u8> {
    let mut v = s.take_outgoing();
    assert_eq!(v.len(), 1);
    let m = v.remove(0);
    assert_eq!(m[..2], hex("e0 04"));
    m[2..].to_vec()
}

#[test]
fn egfx_server_commands_match_the_field_tables() {
    let mut s = EgfxServer::new(EgfxConfig::new());
    assert!(s.open_channel(9));
    // The client advertises version 8.1 with RDPGFX_CAPS_FLAG_SMALL_CACHE | AVC420_ENABLED: header
    // cmdId 0x0012, flags 0, pduLength 22; capsSetCount 1; version 0x00080105, capsDataLength 4,
    // flags 0x12.
    s.receive(&hex(
        "12 00 00 00 16 00 00 00 01 00 05 01 08 00 04 00 00 00 12 00 00 00",
    ));
    let confirm = one(&mut s);
    // RDPGFX_CAPS_CONFIRM_PDU: cmdId 0x0013, pduLength 20, the chosen RDPGFX_CAPSET (version
    // 0x00080105, capsDataLength 4, flags).
    assert_eq!(
        confirm[..16],
        hex("13 00 00 00 14 00 00 00 05 01 08 00 04 00 00 00")
    );
    assert_eq!(confirm.len(), 20);

    // RDPGFX_RESET_GRAPHICS_PDU: always 340 octets (header 8, width, height, monitorCount, one
    // TS_MONITOR_DEF of five 32-bit fields, then zero padding).
    s.reset_graphics(
        1920,
        1080,
        vec![MonitorDef {
            left: 0,
            top: 0,
            right: 1919,
            bottom: 1079,
            flags: 1,
        }],
    )
    .unwrap();
    let reset = one(&mut s);
    assert_eq!(reset.len(), 340);
    assert_eq!(
        reset[..40],
        hex(
            "0e 00 00 00 54 01 00 00 80 07 00 00 38 04 00 00 01 00 00 00 \
             00 00 00 00 00 00 00 00 7f 07 00 00 37 04 00 00 01 00 00 00"
        )
    );
    assert!(reset[40..].iter().all(|b| *b == 0));

    // RDPGFX_CREATE_SURFACE_PDU: surfaceId 3, width 640, height 480, pixelFormat 0x20 (XRGB).
    s.create_surface(3, 640, 480, PixelFormat::Xrgb8888)
        .unwrap();
    assert_eq!(
        one(&mut s),
        hex("09 00 00 00 0f 00 00 00 03 00 80 02 e0 01 20")
    );
    // RDPGFX_MAP_SURFACE_TO_OUTPUT_PDU: surfaceId, reserved, outputOriginX 100, outputOriginY 50.
    s.map_surface_to_output(3, 100, 50).unwrap();
    assert_eq!(
        one(&mut s),
        hex("0f 00 00 00 14 00 00 00 03 00 00 00 64 00 00 00 32 00 00 00")
    );

    // RDPGFX_START_FRAME_PDU: timestamp (ms 250, s 7, min 3, h 13: 250 | 7 << 10 | 3 << 16 |
    // 13 << 22 = 0x03431CFA), frameId.
    let frame = s
        .begin_frame(Some(FrameTime {
            milliseconds: 250,
            seconds: 7,
            minutes: 3,
            hours: 13,
        }))
        .unwrap();
    let start = one(&mut s);
    assert_eq!(start[..12], hex("0b 00 00 00 10 00 00 00 fa 1c 43 03"));
    assert_eq!(start[12..], frame.to_le_bytes());

    // RDPGFX_SOLIDFILL_PDU: surfaceId, fillPixel (B, G, R, XA), fillRectCount, the rectangles
    // (left, top, right, bottom).
    s.solid_fill(
        3,
        Color32 {
            b: 0x11,
            g: 0x22,
            r: 0x33,
            xa: 0xFF,
        },
        vec![rect16(1, 2, 30, 40), rect16(5, 6, 7, 8)],
    )
    .unwrap();
    assert_eq!(
        one(&mut s),
        hex("04 00 00 00 20 00 00 00 03 00 11 22 33 ff 02 00 \
             01 00 02 00 1e 00 28 00 05 00 06 00 07 00 08 00")
    );
    // RDPGFX_SURFACE_TO_SURFACE_PDU: surfaceIdSrc, surfaceIdDest, rectSrc, destPtsCount, points.
    s.surface_to_surface(
        3,
        3,
        rect16(0, 0, 16, 16),
        vec![Point16 { x: 100, y: 200 }, Point16 { x: 300, y: 400 }],
    )
    .unwrap();
    assert_eq!(
        one(&mut s),
        hex(
            "05 00 00 00 1e 00 00 00 03 00 03 00 00 00 00 00 10 00 10 00 02 00 \
             64 00 c8 00 2c 01 90 01"
        )
    );
    // RDPGFX_SURFACE_TO_CACHE_PDU: surfaceId, cacheKey (64-bit), cacheSlot, rectSrc.
    s.surface_to_cache(3, 0x1122_3344_5566_7788, 5, rect16(2, 3, 18, 19))
        .unwrap();
    assert_eq!(
        one(&mut s),
        hex(
            "06 00 00 00 1c 00 00 00 03 00 88 77 66 55 44 33 22 11 05 00 \
             02 00 03 00 12 00 13 00"
        )
    );
    // RDPGFX_CACHE_TO_SURFACE_PDU: cacheSlot, surfaceId, destPtsCount, points.
    s.cache_to_surface(5, 3, vec![Point16 { x: 7, y: 9 }])
        .unwrap();
    assert_eq!(
        one(&mut s),
        hex("07 00 00 00 12 00 00 00 05 00 03 00 01 00 07 00 09 00")
    );
    // RDPGFX_EVICT_CACHE_ENTRY_PDU: cacheSlot.
    s.evict_cache_entry(5).unwrap();
    assert_eq!(one(&mut s), hex("08 00 00 00 0a 00 00 00 05 00"));
    // RDPGFX_WIRE_TO_SURFACE_PDU_1: surfaceId, codecId 0 (uncompressed), pixelFormat, destRect,
    // bitmapDataLength, bitmapData (2 by 1 pixels of 4 octets).
    s.wire_to_surface_1(
        3,
        CodecId::Uncompressed,
        PixelFormat::Argb8888,
        rect16(10, 20, 12, 21),
        hex("01 02 03 04 05 06 07 08"),
    )
    .unwrap();
    assert_eq!(
        one(&mut s),
        hex(
            "01 00 00 00 21 00 00 00 03 00 00 00 21 0a 00 14 00 0c 00 15 00 \
             08 00 00 00 01 02 03 04 05 06 07 08"
        )
    );
    // RDPGFX_END_FRAME_PDU: frameId of the matching start.
    let ended = s.end_frame().unwrap();
    assert_eq!(ended, frame);
    let end = one(&mut s);
    assert_eq!(end[..8], hex("0c 00 00 00 0c 00 00 00"));
    assert_eq!(end[8..], frame.to_le_bytes());
    // RDPGFX_DELETE_SURFACE_PDU: surfaceId.
    s.delete_surface(3).unwrap();
    assert_eq!(one(&mut s), hex("0a 00 00 00 0a 00 00 00 03 00"));
}
